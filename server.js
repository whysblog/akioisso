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

const sessions = new Map();
const authCodes = new Map();

function md5(str) {
  return crypto.createHash('md5').update(String(str)).digest('hex');
}

function randId(bytes = 16) {
  return crypto.randomBytes(bytes).toString('hex');
}

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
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
  const [rows] = await pool.query('SELECT uuid, username, realname, nickname, email, phone, avatar, status FROM user_info WHERE uuid = ? LIMIT 1', [uid]);
  if (!rows.length) return null;
  const u = rows[0];
  const [rRows] = await pool.query('SELECT r.role FROM role r JOIN user_role ur ON ur.role_id = r.id WHERE ur.uid = ?', [uid]);
  u.roles = rRows.map(r => r.role);
  return u;
}

function createSessionCookie(res, user) {
  const sid = randId(24);
  sessions.set(sid, { ...user, exp: Date.now() + 24 * 3600 * 1000 });
  res.cookie('akioi_sso_sid', sid, { httpOnly: true, sameSite: 'lax', maxAge: 24 * 3600 * 1000 });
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

app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin || '*');
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

app.get('/logo.png', (req, res) => res.sendFile(__dirname + '/logo.png'));
app.get('/akioi-sso-client.js', (req, res) => res.sendFile(__dirname + '/akioi-sso-client.js'));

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

const BASE_CSS = `
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:radial-gradient(circle at 15% 20%,#dbeafe 0%,transparent 45%),radial-gradient(circle at 85% 80%,#e0e7ff 0%,transparent 45%),#f8fafc;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif;color:#0f172a;padding:20px}
.card{width:100%;max-width:440px;background:rgba(255,255,255,.96);border-radius:18px;padding:30px 28px;box-shadow:0 24px 60px rgba(15,23,42,.1);border:1px solid #e2e8f0}
.card.wide{max-width:860px}
.brand{text-align:center;margin-bottom:18px}
.brand img{height:54px;margin-bottom:6px}
.brand h2{margin:0;font-size:21px;font-weight:800;letter-spacing:-.3px}
.brand p{margin:6px 0 0;font-size:13px;color:#64748b}
.tabs{display:flex;background:#f1f5f9;border-radius:10px;padding:4px;margin-bottom:18px}
.tab{flex:1;text-align:center;padding:8px;border-radius:8px;font-size:13px;font-weight:600;color:#64748b;cursor:pointer;text-decoration:none}
.tab.active{background:#fff;color:#2563eb;box-shadow:0 2px 8px rgba(15,23,42,.06)}
label{display:block;font-size:12px;font-weight:600;color:#475569;margin-bottom:4px}
input,textarea{width:100%;padding:10px 12px;border:1px solid #cbd5e1;border-radius:9px;margin-bottom:12px;font-size:14px;outline:none;transition:border .15s}
input:focus,textarea:focus{border-color:#2563eb;box-shadow:0 0 0 3px rgba(37,99,235,.12)}
.row2{display:grid;grid-template-columns:1fr 1fr;gap:10px}
button,.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;width:100%;height:40px;border:0;border-radius:9px;background:#2563eb;color:#fff;font-size:14px;font-weight:600;cursor:pointer;text-decoration:none;transition:all .15s}
button:hover,.btn:hover{background:#1d4ed8}
.btn.sec{background:#f1f5f9;color:#334155;border:1px solid #e2e8f0}
.btn.sec:hover{background:#e2e8f0}
.btn.danger{background:#ef4444;color:#fff}
.btn.sm{width:auto;height:30px;padding:0 12px;font-size:12px}
.alert{padding:10px 12px;border-radius:9px;font-size:13px;margin-bottom:14px}
.alert.err{background:#fef2f2;color:#b91c1c;border:1px solid #fecaca}
.alert.ok{background:#ecfdf5;color:#047857;border:1px solid #a7f3d0}
.grid-apps{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:12px;margin:16px 0}
.app-tile{display:block;padding:14px;border:1px solid #e2e8f0;border-radius:12px;text-decoration:none;color:inherit;background:#fff;transition:all .15s}
.app-tile:hover{border-color:#2563eb;transform:translateY(-2px);box-shadow:0 8px 20px rgba(37,99,235,.08)}
.app-tile b{display:block;font-size:15px;color:#0f172a;margin-bottom:4px}
.app-tile span{font-size:12px;color:#64748b}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600;background:#dbeafe;color:#1d4ed8;margin-right:4px}
table{width:100%;border-collapse:collapse;font-size:13px;margin-top:12px}
th,td{border:1px solid #e2e8f0;padding:8px 10px;text-align:left}
th{background:#f8fafc;color:#475569}
.foot{margin-top:16px;text-align:center;font-size:12px;color:#94a3b8}
`;

function renderAuthPage({ mode = 'login', clientName = '', clientId = '', redirectUri = '', state = '', error = '', msg = '' }) {
  const qs = `client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&state=${encodeURIComponent(state)}`;
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Akioi 统一账号中心 (SSO)</title><style>${BASE_CSS}</style></head><body>
<div class="card">
  <div class="brand">
    <img src="/logo.png" alt="Akioi">
    <h2>Akioi 统一账号中心</h2>
    <p>${clientName ? '正在授权登录：<b>' + esc(clientName) + '</b>' : '一个 Akioi 账号，畅通全站服务'}</p>
  </div>
  <div class="tabs">
    <a class="tab ${mode === 'login' ? 'active' : ''}" href="/authorize?mode=login&${qs}">账号登录</a>
    <a class="tab ${mode === 'register' ? 'active' : ''}" href="/authorize?mode=register&${qs}">注册新账号</a>
  </div>
  ${error ? `<div class="alert err">${esc(error)}</div>` : ''}
  ${msg ? `<div class="alert ok">${esc(msg)}</div>` : ''}
  ${mode === 'register' ? `
  <form method="POST" action="/register">
    <input type="hidden" name="client_id" value="${esc(clientId)}">
    <input type="hidden" name="redirect_uri" value="${esc(redirectUri)}">
    <input type="hidden" name="state" value="${esc(state)}">
    <label>用户名 *</label>
    <input name="username" placeholder="3~20位字母/数字/下划线" required>
    <div class="row2">
      <div><label>真实姓名 *</label><input name="realname" placeholder="请输入真实姓名" required></div>
      <div><label>手机号 *</label><input name="phone" placeholder="11位手机号" required></div>
    </div>
    <label>邮箱（选填）</label>
    <input name="email" type="email" placeholder="example@akioi.top">
    <div class="row2">
      <div><label>设置密码 *</label><input name="password" type="password" placeholder="至少6位" required></div>
      <div><label>确认密码 *</label><input name="password2" type="password" placeholder="再次输入密码" required></div>
    </div>
    <button type="submit">注册并登录</button>
  </form>` : `
  <form method="POST" action="/login">
    <input type="hidden" name="client_id" value="${esc(clientId)}">
    <input type="hidden" name="redirect_uri" value="${esc(redirectUri)}">
    <input type="hidden" name="state" value="${esc(state)}">
    <label>用户名 / 邮箱 / 手机号</label>
    <input name="username" placeholder="请输入 Akioi 账号" required autofocus>
    <label>密码</label>
    <input name="password" type="password" placeholder="请输入密码" required>
    <button type="submit">登录并授权</button>
  </form>`}
  <div class="foot">Akioi Unified Identity · Standard OAuth2 / OIDC</div>
</div></body></html>`;
}

function renderPortalPage(user, { msg = '', error = '' } = {}) {
  const isRoot = (user.roles || []).includes('root');
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Akioi 账号中心</title><style>${BASE_CSS}</style></head><body>
<div class="card wide">
  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;border-bottom:1px solid #e2e8f0;padding-bottom:16px;margin-bottom:16px">
    <div style="display:flex;align-items:center;gap:12px">
      <img src="/logo.png" style="height:44px">
      <div>
        <div style="font-size:18px;font-weight:800">${esc(user.realname || user.username)} <span style="font-size:13px;font-weight:400;color:#64748b">(@${esc(user.username)})</span></div>
        <div style="margin-top:4px">${(user.roles || ['default_user']).map(r => `<span class="badge">${esc(r)}</span>`).join('')}</div>
      </div>
    </div>
    <div style="display:flex;gap:8px">
      ${isRoot ? '<a class="btn sm" href="/admin">SSO 应用管理</a>' : ''}
      <a class="btn sm sec" href="/logout">退出登录</a>
    </div>
  </div>
  ${error ? `<div class="alert err">${esc(error)}</div>` : ''}
  ${msg ? `<div class="alert ok">${esc(msg)}</div>` : ''}
  <h3 style="margin:0 0 8px;font-size:15px">已接入 Akioi 服务</h3>
  <div class="grid-apps">
    <a class="app-tile" href="https://fastoj.akioi.top" target="_blank"><b>🚀 Akioi OJ（加速站）</b><span>在线评测、题单、客观题与视频课程</span></a>
    <a class="app-tile" href="https://akioi.top:8300" target="_blank"><b>🔒 Akioi OJ（源站）</b><span>源站 HTTPS 与网页直播开播</span></a>
    <a class="app-tile" href="https://fastoj.akioi.top/excalidraw/" target="_blank"><b>🎨 Akioi 在线画板</b><span>支持云端保存与离线 PWA 的手绘白板</span></a>
    <a class="app-tile" href="https://fastdownload.akioi.top" target="_blank"><b>☁️ Akioi 云盘</b><span>课件与软件资源下载</span></a>
  </div>
  <h3 style="margin:20px 0 10px;font-size:15px">修改登录密码</h3>
  <form method="POST" action="/change-password" style="max-width:460px">
    <div class="row2">
      <div><label>当前密码</label><input name="oldPassword" type="password" required></div>
      <div><label>新密码（至少6位）</label><input name="newPassword" type="password" required></div>
    </div>
    <button type="submit" class="btn sm">保存新密码</button>
  </form>
  <div class="foot">OIDC Discovery: <code>/.well-known/openid-configuration</code></div>
</div></body></html>`;
}

app.get('/', (req, res) => {
  const user = getSession(req);
  if (user) return res.send(renderPortalPage(user, { msg: req.query.msg, error: req.query.error }));
  res.send(renderAuthPage({ mode: req.query.mode === 'register' ? 'register' : 'login' }));
});

app.get('/authorize', async (req, res) => {
  try {
    const mode = req.query.mode === 'register' ? 'register' : 'login';
    const clientId = String(req.query.client_id || '').trim();
    const redirectUri = String(req.query.redirect_uri || '').trim();
    const state = String(req.query.state || '');
    let client = null;
    if (clientId) {
      const [rows] = await pool.query('SELECT * FROM sso_client WHERE client_id = ? AND status = 1 LIMIT 1', [clientId]);
      client = rows[0] || null;
      if (!client) return res.status(400).send(renderAuthPage({ error: '未注册或已禁用的 client_id' }));
      if (!isRedirectAllowed(client, redirectUri)) {
        return res.status(403).send(renderAuthPage({ clientName: client.name, error: 'redirect_uri 不在白名单中' }));
      }
    }
    const sess = getSession(req);
    if (sess && client && redirectUri) {
      return issueCodeAndRedirect(res, sess, clientId, redirectUri, state);
    }
    if (sess && !client) return res.redirect('/');
    res.send(renderAuthPage({ mode, clientName: client ? client.name : '', clientId, redirectUri, state }));
  } catch (e) {
    res.status(500).send('SSO Server Error: ' + e.message);
  }
});

app.post('/login', async (req, res) => {
  try {
    const account = String(req.body.username || '').trim();
    const password = String(req.body.password || '');
    const clientId = String(req.body.client_id || '').trim();
    const redirectUri = String(req.body.redirect_uri || '').trim();
    const state = String(req.body.state || '');

    const [rows] = await pool.query(
      'SELECT uuid, username, password, status FROM user_info WHERE username = ? OR email = ? OR phone = ? LIMIT 1',
      [account, account, account]
    );
    const u = rows[0];
    if (!u || u.status !== 0 || (u.password !== md5(password) && u.password !== password)) {
      return res.status(401).send(renderAuthPage({ mode: 'login', clientId, redirectUri, state, error: '账号或密码错误' }));
    }
    const fullUser = await loadUserByUid(u.uuid);
    createSessionCookie(res, fullUser);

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

app.post('/register', async (req, res) => {
  try {
    const username = String(req.body.username || '').trim();
    const realname = String(req.body.realname || '').trim();
    const phone = String(req.body.phone || '').trim();
    const email = String(req.body.email || '').trim() || null;
    const password = String(req.body.password || '');
    const password2 = String(req.body.password2 || '');
    const clientId = String(req.body.client_id || '').trim();
    const redirectUri = String(req.body.redirect_uri || '').trim();
    const state = String(req.body.state || '');

    const fail = (error) => res.status(400).send(renderAuthPage({ mode: 'register', clientId, redirectUri, state, error }));
    if (username.length < 3 || username.length > 20) return fail('用户名长度需在 3~20 位之间');
    if (!realname) return fail('请填写真实姓名');
    if (!/^1\d{10}$/.test(phone)) return fail('请输入有效的 11 位手机号');
    if (password.length < 6) return fail('密码长度不能少于 6 位');
    if (password !== password2) return fail('两次输入的密码不一致');

    const [exist] = await pool.query('SELECT uuid FROM user_info WHERE username = ? LIMIT 1', [username]);
    if (exist.length) return fail('该用户名已被注册');

    const uuid = randId(16);
    await pool.query(
      'INSERT INTO user_info (uuid, username, password, realname, phone, email, status) VALUES (?, ?, ?, ?, ?, ?, 0)',
      [uuid, username, md5(password), realname, phone, email]
    );
    await pool.query('INSERT IGNORE INTO user_role (uid, role_id) VALUES (?, 1002)', [uuid]);
    const fullUser = await loadUserByUid(uuid);
    createSessionCookie(res, fullUser);

    if (clientId && redirectUri) {
      const [cRows] = await pool.query('SELECT * FROM sso_client WHERE client_id = ? AND status = 1 LIMIT 1', [clientId]);
      if (cRows[0] && isRedirectAllowed(cRows[0], redirectUri)) {
        return issueCodeAndRedirect(res, fullUser, clientId, redirectUri, state);
      }
    }
    res.redirect('/?msg=' + encodeURIComponent('注册成功，已自动登录 Akioi 账号中心'));
  } catch (e) {
    res.status(500).send('Register Error: ' + e.message);
  }
});

app.post('/change-password', async (req, res) => {
  const sess = getSession(req);
  if (!sess) return res.redirect('/');
  const oldPwd = String(req.body.oldPassword || '');
  const newPwd = String(req.body.newPassword || '');
  if (newPwd.length < 6) return res.redirect('/?error=' + encodeURIComponent('新密码不能少于 6 位'));
  const [rows] = await pool.query('SELECT password FROM user_info WHERE uuid = ? LIMIT 1', [sess.uuid]);
  if (!rows[0] || (rows[0].password !== md5(oldPwd) && rows[0].password !== oldPwd)) {
    return res.redirect('/?error=' + encodeURIComponent('当前密码错误'));
  }
  await pool.query('UPDATE user_info SET password = ? WHERE uuid = ?', [md5(newPwd), sess.uuid]);
  res.redirect('/?msg=' + encodeURIComponent('密码修改成功'));
});

app.get('/admin', async (req, res) => {
  const sess = getSession(req);
  if (!sess || !(sess.roles || []).includes('root')) return res.status(403).send('仅超级管理员可访问 SSO 应用管理');
  const [clients] = await pool.query('SELECT * FROM sso_client ORDER BY gmt_create DESC');
  const rowsHtml = clients.map(c => `<tr>
    <td><code>${esc(c.client_id)}</code></td><td>${esc(c.name)}</td><td><code>${esc(c.client_secret)}</code></td>
    <td style="max-width:260px;word-break:break-all">${esc(c.redirect_uris)}</td>
    <td><form method="POST" action="/admin/delete" style="margin:0"><input type="hidden" name="client_id" value="${esc(c.client_id)}"><button class="btn sm danger" type="submit">删除</button></form></td>
  </tr>`).join('');
  res.send(`<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>Akioi SSO 应用管理</title><style>${BASE_CSS}</style></head><body>
  <div class="card wide">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px">
      <h2 style="margin:0">Akioi SSO 应用管理（OAuth2 / OIDC）</h2>
      <a class="btn sm sec" href="/">返回账号中心</a>
    </div>
    <form method="POST" action="/admin/save" style="background:#f8fafc;padding:14px;border-radius:10px;border:1px solid #e2e8f0;margin-bottom:14px">
      <div class="row2">
        <div><label>Client ID</label><input name="client_id" placeholder="如 nextcloud" required></div>
        <div><label>应用名称</label><input name="name" placeholder="如 Akioi 云盘" required></div>
      </div>
      <div class="row2">
        <div><label>Client Secret（留空自动生成）</label><input name="client_secret" placeholder="留空随机生成"></div>
        <div><label>回调白名单（逗号分隔）</label><input name="redirect_uris" placeholder="https://fastdownload.akioi.top/apps/user_oidc/code" required></div>
      </div>
      <button class="btn sm" type="submit">添加 / 更新应用</button>
    </form>
    <table><thead><tr><th>Client ID</th><th>应用名称</th><th>Client Secret</th><th>回调白名单</th><th>操作</th></tr></thead><tbody>${rowsHtml}</tbody></table>
  </div></body></html>`);
});

app.post('/admin/save', async (req, res) => {
  const sess = getSession(req);
  if (!sess || !(sess.roles || []).includes('root')) return res.status(403).send('Forbidden');
  const clientId = String(req.body.client_id || '').trim();
  const name = String(req.body.name || '').trim();
  const secret = String(req.body.client_secret || '').trim() || randId(16);
  const uris = String(req.body.redirect_uris || '').trim();
  await pool.query(
    'INSERT INTO sso_client (client_id, client_secret, name, redirect_uris, auto_approve, status) VALUES (?, ?, ?, ?, 1, 1) ' +
    'ON DUPLICATE KEY UPDATE name=VALUES(name), client_secret=VALUES(client_secret), redirect_uris=VALUES(redirect_uris), status=1',
    [clientId, secret, name, uris]
  );
  res.redirect('/admin');
});

app.post('/admin/delete', async (req, res) => {
  const sess = getSession(req);
  if (!sess || !(sess.roles || []).includes('root')) return res.status(403).send('Forbidden');
  await pool.query('DELETE FROM sso_client WHERE client_id = ?', [String(req.body.client_id || '')]);
  res.redirect('/admin');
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
      phone: u.phone || '',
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
  res.redirect(req.query.redirect_uri || '/');
});

if (SSL_CERT && SSL_KEY && fs.existsSync(SSL_CERT) && fs.existsSync(SSL_KEY)) {
  https.createServer({ cert: fs.readFileSync(SSL_CERT), key: fs.readFileSync(SSL_KEY) }, app)
    .listen(PORT, () => console.log(`Akioi SSO (HTTPS) listening on :${PORT}`));
} else {
  http.createServer(app)
    .listen(PORT, () => console.log(`Akioi SSO (HTTP) listening on :${PORT}`));
}

const crypto = require('crypto');
if (!globalThis.crypto) globalThis.crypto = crypto.webcrypto;
const fs = require('fs');
const http = require('http');
const https = require('https');
const express = require('express');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const mysql = require('mysql2/promise');
const nodemailer = require('nodemailer');
const {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse
} = require('@simplewebauthn/server');

const PORT = Number(process.env.PORT || 8400);
const INTERNAL_HTTP_PORT = Number(process.env.INTERNAL_HTTP_PORT || 0);
const PUBLIC_ORIGIN = (process.env.PUBLIC_ORIGIN || '').replace(/\/+$/, '');
const NEXTCLOUD_INTERNAL_URL = (process.env.NEXTCLOUD_INTERNAL_URL || 'https://192.168.0.10').replace(/\/+$/, '');
const DB_HOST = process.env.DB_HOST || 'hoj-mysql';
const DB_PORT = Number(process.env.DB_PORT || 3306);
const DB_USER = process.env.DB_USER || 'root';
const DB_PASSWORD = process.env.DB_PASSWORD || 'hoj123456';
const DB_NAME = process.env.DB_NAME || 'hoj';
const JWT_SECRET = process.env.JWT_SECRET || 'akioi-sso-jwt-secret-2026';
const SSL_CERT = process.env.SSL_CERT || '';
const SSL_KEY = process.env.SSL_KEY || '';

// Email (SMTP) config
const SMTP_HOST = process.env.SMTP_HOST || 'smtp.qq.com';
const SMTP_PORT = Number(process.env.SMTP_PORT || 465);
const SMTP_SECURE = String(process.env.SMTP_SECURE || 'true') !== 'false';
const SMTP_USER = process.env.SMTP_USER || '';
const SMTP_PASS = process.env.SMTP_PASS || '';

// Aliyun SMS config
const ALIYUN_SMS_ENDPOINT = process.env.ALIYUN_SMS_ENDPOINT || 'dysmsapi.aliyuncs.com';
const ALIYUN_SMS_ACCESS_KEY_ID = process.env.ALIYUN_SMS_ACCESS_KEY_ID || '';
const ALIYUN_SMS_ACCESS_KEY_SECRET = process.env.ALIYUN_SMS_ACCESS_KEY_SECRET || '';
const ALIYUN_SMS_SIGN_NAME = process.env.ALIYUN_SMS_SIGN_NAME || '';
const ALIYUN_SMS_RESET_TEMPLATE_CODE = process.env.ALIYUN_SMS_RESET_TEMPLATE_CODE || '';

const mailTransporter = (SMTP_USER && SMTP_PASS) ? nodemailer.createTransport({
  host: SMTP_HOST,
  port: SMTP_PORT,
  secure: SMTP_SECURE,
  auth: { user: SMTP_USER, pass: SMTP_PASS }
}) : null;

const smsEnabled = Boolean(ALIYUN_SMS_ACCESS_KEY_ID && ALIYUN_SMS_ACCESS_KEY_SECRET && ALIYUN_SMS_SIGN_NAME && ALIYUN_SMS_RESET_TEMPLATE_CODE);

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
const verifyCodes = new Map(); // key: `${purpose}:${target}` -> { code, exp, sentAt }
const webauthnChallenges = new Map(); // key: challengeId -> { challenge, uid, exp }

function getWebAuthnRp(req) {
  const origin = PUBLIC_ORIGIN || `${(req.socket && req.socket.encrypted) || req.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http'}://${req.headers.host}`;
  const u = new URL(origin);
  return { rpName: 'Akioi 统一账号中心', rpID: u.hostname, origin: u.origin };
}

// RS256 keypair for OIDC id_token & JWKS
const OIDC_KID = 'akioi-sso-rs256-1';
const { publicKey: OIDC_PUB_KEY, privateKey: OIDC_PRIV_KEY } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
});
const OIDC_JWK = (() => {
  const jwk = crypto.createPublicKey(OIDC_PUB_KEY).export({ format: 'jwk' });
  return { ...jwk, kid: OIDC_KID, use: 'sig', alg: 'RS256' };
})();

function gen6Code() {
  return String(Math.floor(100000 + Math.random() * 900000));
}

function checkCode(purpose, target, code) {
  const key = `${purpose}:${target}`;
  const entry = verifyCodes.get(key);
  if (!entry || entry.exp < Date.now() || entry.code !== String(code || '').trim()) {
    return false;
  }
  verifyCodes.delete(key);
  return true;
}

function popEncode(str) {
  return encodeURIComponent(String(str))
    .replace(/!/g, '%21')
    .replace(/'/g, '%27')
    .replace(/\(/g, '%28')
    .replace(/\)/g, '%29')
    .replace(/\*/g, '%2A');
}

function sendAliyunSms(phone, code, templateCode = ALIYUN_SMS_RESET_TEMPLATE_CODE) {
  return new Promise((resolve, reject) => {
    if (!smsEnabled) return reject(new Error('短信服务未配置'));
    const params = {
      AccessKeyId: ALIYUN_SMS_ACCESS_KEY_ID,
      Action: 'SendSms',
      Format: 'JSON',
      PhoneNumbers: phone,
      RegionId: 'cn-hangzhou',
      SignName: ALIYUN_SMS_SIGN_NAME,
      SignatureMethod: 'HMAC-SHA1',
      SignatureNonce: randId(12),
      SignatureVersion: '1.0',
      TemplateCode: templateCode,
      TemplateParam: JSON.stringify({ code }),
      Timestamp: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
      Version: '2017-05-25'
    };
    const sortedKeys = Object.keys(params).sort();
    const canonicalized = sortedKeys.map(k => `${popEncode(k)}=${popEncode(params[k])}`).join('&');
    const stringToSign = `GET&%2F&${popEncode(canonicalized)}`;
    const signature = crypto
      .createHmac('sha1', `${ALIYUN_SMS_ACCESS_KEY_SECRET}&`)
      .update(stringToSign)
      .digest('base64');
    const url = `https://${ALIYUN_SMS_ENDPOINT}/?Signature=${popEncode(signature)}&${canonicalized}`;
    https.get(url, (resp) => {
      let raw = '';
      resp.on('data', chunk => { raw += chunk; });
      resp.on('end', () => {
        try {
          const data = JSON.parse(raw);
          if (data.Code === 'OK') return resolve(data);
          reject(new Error(data.Message || data.Code || '短信发送失败'));
        } catch (e) {
          reject(new Error('短信接口响应解析失败'));
        }
      });
    }).on('error', reject);
  });
}

async function sendVerifyEmail(email, code, title = 'Akioi 账号验证码') {
  if (!mailTransporter) throw new Error('邮箱服务未配置');
  await mailTransporter.sendMail({
    from: `"Akioi 账号中心" <${SMTP_USER}>`,
    to: email,
    subject: `${title}：${code}`,
    html: `<div style="font-family:sans-serif;max-width:480px;margin:0 auto;padding:24px;border:1px solid #e2e8f0;border-radius:12px">
      <h2 style="margin:0 0 12px;color:#0f172a">${esc(title)}</h2>
      <p style="color:#475569;font-size:14px">您正在进行 Akioi 统一账号安全验证，验证码为：</p>
      <div style="font-size:30px;font-weight:800;letter-spacing:6px;color:#2563eb;padding:14px 0">${esc(code)}</div>
      <p style="color:#94a3b8;font-size:12px">验证码 5 分钟内有效，请勿泄露给他人。如非本人操作请忽略本邮件。</p>
    </div>`
  });
}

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

function issueCodeAndRedirect(res, user, clientId, redirectUri, state, nonce = '', mappedUsername = '') {
  const code = randId(20);
  authCodes.set(code, { uid: user.uuid, clientId, redirectUri, nonce: nonce || '', mappedUsername: mappedUsername || '', exp: Date.now() + 5 * 60 * 1000 });
  const sep = redirectUri.includes('?') ? '&' : '?';
  let url = `${redirectUri}${sep}code=${encodeURIComponent(code)}`;
  if (state) url += `&state=${encodeURIComponent(state)}`;
  return res.redirect(302, url);
}

pool.query(`
  CREATE TABLE IF NOT EXISTS sso_nextcloud_bind (
    uid VARCHAR(64) PRIMARY KEY,
    nc_username VARCHAR(128) NOT NULL UNIQUE,
    gmt_create DATETIME DEFAULT CURRENT_TIMESTAMP
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
`).catch(e => console.error('Init sso_nextcloud_bind failed:', e.message));

pool.query(`
  CREATE TABLE IF NOT EXISTS sso_oj_bind (
    uid VARCHAR(64) PRIMARY KEY,
    oj_username VARCHAR(128) NOT NULL UNIQUE,
    gmt_create DATETIME DEFAULT CURRENT_TIMESTAMP
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
`).catch(e => console.error('Init sso_oj_bind failed:', e.message));

pool.query(`
  CREATE TABLE IF NOT EXISTS sso_webauthn_cred (
    id INT AUTO_INCREMENT PRIMARY KEY,
    uid VARCHAR(64) NOT NULL,
    credential_id VARCHAR(255) NOT NULL UNIQUE,
    public_key TEXT NOT NULL,
    counter BIGINT NOT NULL DEFAULT 0,
    transports VARCHAR(255) DEFAULT '',
    device_name VARCHAR(128) DEFAULT '安全密钥',
    gmt_create DATETIME DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_uid (uid)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
`).catch(e => console.error('Init sso_webauthn_cred failed:', e.message));

async function getNextcloudBind(uid) {
  const [rows] = await pool.query('SELECT nc_username FROM sso_nextcloud_bind WHERE uid = ? LIMIT 1', [uid]);
  return rows[0] ? rows[0].nc_username : null;
}

async function getOjBind(uid) {
  const [rows] = await pool.query('SELECT oj_username FROM sso_oj_bind WHERE uid = ? LIMIT 1', [uid]);
  return rows[0] ? rows[0].oj_username : null;
}

function verifyNextcloudCredentials(ncUser, ncPass) {
  return new Promise((resolve) => {
    try {
      const u = new URL(`${NEXTCLOUD_INTERNAL_URL}/ocs/v2.php/cloud/user?format=json`);
      const lib = u.protocol === 'https:' ? https : http;
      const auth = Buffer.from(`${ncUser}:${ncPass}`).toString('base64');
      const req = lib.request({
        hostname: u.hostname,
        port: u.port || (u.protocol === 'https:' ? 443 : 80),
        path: u.pathname + u.search,
        method: 'GET',
        rejectUnauthorized: false,
        timeout: 8000,
        headers: {
          'Authorization': `Basic ${auth}`,
          'OCS-APIRequest': 'true',
          'Accept': 'application/json'
        }
      }, (resp) => {
        let raw = '';
        resp.on('data', c => { raw += c; });
        resp.on('end', () => {
          if (resp.statusCode === 200) {
            try {
              const data = JSON.parse(raw);
              if (data && data.ocs && data.ocs.meta && data.ocs.meta.status === 'ok' && data.ocs.data && data.ocs.data.id) {
                return resolve({ ok: true, id: data.ocs.data.id });
              }
            } catch (_) {}
          }
          resolve({ ok: false, error: '网盘用户名或密码错误' });
        });
      });
      req.on('error', (e) => resolve({ ok: false, error: '无法连接网盘验证服务：' + e.message }));
      req.on('timeout', () => { req.destroy(); resolve({ ok: false, error: '连接网盘验证超时' }); });
      req.end();
    } catch (e) {
      resolve({ ok: false, error: e.message });
    }
  });
}

function renderBindNextcloudPage({ user, clientId = '', redirectUri = '', state = '', nonce = '', error = '' }) {
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>绑定 Akioi 云盘账号</title><style>${BASE_CSS}</style></head><body>
<div class="card">
  <div class="brand">
    <img src="/logo.png" alt="Akioi">
    <h2>绑定 Akioi 云盘账号</h2>
    <p>当前 Akioi 账号：<b>${esc(user.realname || user.username)}</b> (@${esc(user.username)})</p>
  </div>
  ${error ? `<div class="alert err">${esc(error)}</div>` : ''}
  <div style="font-size:13px;color:#475569;margin-bottom:14px;line-height:1.6">
    首次通过 Akioi 统一账号登录云盘，请先绑定你已有的网盘账号（或一键开通新网盘账号）：
  </div>
  <form method="POST" action="/bind-nextcloud">
    <input type="hidden" name="action" value="bind">
    <input type="hidden" name="client_id" value="${esc(clientId)}">
    <input type="hidden" name="redirect_uri" value="${esc(redirectUri)}">
    <input type="hidden" name="state" value="${esc(state)}">
    <input type="hidden" name="nonce" value="${esc(nonce)}">
    <label>已有网盘用户名 *</label>
    <input name="nc_username" placeholder="请输入原 Nextcloud 用户名" required autofocus>
    <label>已有网盘密码 *</label>
    <input name="nc_password" type="password" placeholder="请输入原 Nextcloud 密码（仅用于验证归属）" required>
    <button type="submit">验证并绑定已有网盘账号</button>
  </form>
  <div style="text-align:center;color:#94a3b8;font-size:12px;margin:14px 0">— 或者 —</div>
  <form method="POST" action="/bind-nextcloud">
    <input type="hidden" name="action" value="create">
    <input type="hidden" name="client_id" value="${esc(clientId)}">
    <input type="hidden" name="redirect_uri" value="${esc(redirectUri)}">
    <input type="hidden" name="state" value="${esc(state)}">
    <input type="hidden" name="nonce" value="${esc(nonce)}">
    <button type="submit" class="btn sec">没有旧网盘账号，直接开通新网盘</button>
  </form>
  <div class="foot">绑定后下次登录将自动直达云盘，可在账号中心随时解绑</div>
</div></body></html>`;
}

function renderBindOjPage({ user, clientId = '', redirectUri = '', state = '', nonce = '', error = '' }) {
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>绑定 Akioi OJ 账号</title><style>${BASE_CSS}</style></head><body>
<div class="card">
  <div class="brand">
    <img src="/logo.png" alt="Akioi">
    <h2>绑定 Akioi OJ 账号</h2>
    <p>当前 Akioi 统一账号：<b>${esc(user.realname || user.username)}</b> (@${esc(user.username)})</p>
  </div>
  ${error ? `<div class="alert err">${esc(error)}</div>` : ''}
  <div style="font-size:13px;color:#475569;margin-bottom:14px;line-height:1.6">
    首次通过统一账号登录 OJ，请绑定你已有的 OJ 账号（验证原 OJ 账号密码），或直接以当前账号进入：
  </div>
  <form method="POST" action="/bind-oj">
    <input type="hidden" name="action" value="bind">
    <input type="hidden" name="client_id" value="${esc(clientId)}">
    <input type="hidden" name="redirect_uri" value="${esc(redirectUri)}">
    <input type="hidden" name="state" value="${esc(state)}">
    <input type="hidden" name="nonce" value="${esc(nonce)}">
    <label>已有 OJ 用户名 *</label>
    <input name="oj_username" placeholder="请输入原 OJ 用户名" required autofocus>
    <label>已有 OJ 密码 *</label>
    <input name="oj_password" type="password" placeholder="请输入原 OJ 密码（仅用于验证归属）" required>
    <button type="submit">验证并绑定已有 OJ 账号</button>
  </form>
  <div style="text-align:center;color:#94a3b8;font-size:12px;margin:14px 0">— 或者 —</div>
  <form method="POST" action="/bind-oj">
    <input type="hidden" name="action" value="self">
    <input type="hidden" name="client_id" value="${esc(clientId)}">
    <input type="hidden" name="redirect_uri" value="${esc(redirectUri)}">
    <input type="hidden" name="state" value="${esc(state)}">
    <input type="hidden" name="nonce" value="${esc(nonce)}">
    <button type="submit" class="btn sec">直接绑定当前账号 (@${esc(user.username)}) 并进入 OJ</button>
  </form>
  <div class="foot">绑定后下次登录将自动直达 OJ，可在账号中心随时解绑</div>
</div></body></html>`;
}

async function authorizeOrBind(res, user, clientId, redirectUri, state, nonce = '') {
  if (clientId === 'nextcloud') {
    const boundNcUser = await getNextcloudBind(user.uuid);
    if (!boundNcUser) {
      return res.send(renderBindNextcloudPage({ user, clientId, redirectUri, state, nonce }));
    }
    return issueCodeAndRedirect(res, user, clientId, redirectUri, state, nonce, boundNcUser);
  }
  if (clientId === 'akioi-oj' || clientId === 'akioi-excalidraw') {
    const boundOjUser = await getOjBind(user.uuid);
    if (!boundOjUser) {
      return res.send(renderBindOjPage({ user, clientId, redirectUri, state, nonce }));
    }
    return issueCodeAndRedirect(res, user, clientId, redirectUri, state, nonce, boundOjUser);
  }
  return issueCodeAndRedirect(res, user, clientId, redirectUri, state, nonce);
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

app.get('/jwks', (req, res) => {
  res.json({ keys: [OIDC_JWK] });
});

app.get('/.well-known/openid-configuration', (req, res) => {
  const isHttps = req.socket && req.socket.encrypted;
  const proto = req.headers['x-forwarded-proto'] || (isHttps ? 'https' : 'http');
  const base = `${proto}://${req.headers.host}`;
  const pubBase = PUBLIC_ORIGIN || base;
  res.json({
    issuer: base,
    authorization_endpoint: `${pubBase}/authorize`,
    token_endpoint: `${base}/token`,
    userinfo_endpoint: `${base}/userinfo`,
    jwks_uri: `${base}/jwks`,
    end_session_endpoint: `${pubBase}/logout`,
    response_types_supported: ['code'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256'],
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
.code-row{display:flex;gap:8px;align-items:stretch;margin-bottom:12px}
.code-row input{margin-bottom:0;flex:1}
.code-row button{width:auto;white-space:nowrap;padding:0 14px;height:auto;font-size:13px}
.sub-tabs{display:flex;gap:8px;margin-bottom:12px}
.sub-tab{flex:1;text-align:center;padding:6px;border:1px solid #cbd5e1;border-radius:8px;font-size:12px;font-weight:600;color:#475569;cursor:pointer;background:#fff}
.sub-tab.active{border-color:#2563eb;color:#2563eb;background:#eff6ff}
button,.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;width:100%;height:40px;border:0;border-radius:9px;background:#2563eb;color:#fff;font-size:14px;font-weight:600;cursor:pointer;text-decoration:none;transition:all .15s}
button:disabled{opacity:.6;cursor:not-allowed}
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

function renderAuthPage({ mode = 'login', clientName = '', clientId = '', redirectUri = '', state = '', nonce = '', error = '', msg = '' }) {
  const qs = `client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&state=${encodeURIComponent(state)}&nonce=${encodeURIComponent(nonce)}`;
  const emailRequired = Boolean(mailTransporter);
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
    <a class="tab ${mode === 'reset' ? 'active' : ''}" href="/authorize?mode=reset&${qs}">忘记密码</a>
  </div>
  <div id="js-alert" style="display:none"></div>
  ${error ? `<div class="alert err">${esc(error)}</div>` : ''}
  ${msg ? `<div class="alert ok">${esc(msg)}</div>` : ''}
  ${mode === 'register' ? `
  <form method="POST" action="/register">
    <input type="hidden" name="client_id" value="${esc(clientId)}">
    <input type="hidden" name="redirect_uri" value="${esc(redirectUri)}">
    <input type="hidden" name="state" value="${esc(state)}">
    <input type="hidden" name="nonce" value="${esc(nonce)}">
    <label>用户名 *</label>
    <input name="username" placeholder="3~20位字母/数字/下划线" required>
    <div class="row2">
      <div><label>真实姓名 *</label><input name="realname" placeholder="请输入真实姓名" required></div>
      <div><label>手机号 *</label><input name="phone" placeholder="11位手机号" required></div>
    </div>
    <label>邮箱 ${emailRequired ? '*' : '（选填）'}</label>
    <div class="code-row">
      <input id="reg-email" name="email" type="email" placeholder="example@qq.com" ${emailRequired ? 'required' : ''}>
      ${emailRequired ? '<button type="button" class="btn sec" id="btn-reg-email" onclick="sendCode(\'email\',\'register\',\'reg-email\',this)">获取验证码</button>' : ''}
    </div>
    ${emailRequired ? '<label>邮箱验证码 *</label><input name="emailCode" placeholder="请输入6位邮箱验证码" required>' : ''}
    <div class="row2">
      <div><label>设置密码 *</label><input name="password" type="password" placeholder="至少6位" required></div>
      <div><label>确认密码 *</label><input name="password2" type="password" placeholder="再次输入密码" required></div>
    </div>
    <button type="submit">注册并登录</button>
  </form>` : mode === 'reset' ? `
  <form method="POST" action="/reset-password">
    <input type="hidden" name="client_id" value="${esc(clientId)}">
    <input type="hidden" name="redirect_uri" value="${esc(redirectUri)}">
    <input type="hidden" name="state" value="${esc(state)}">
    <input type="hidden" name="nonce" value="${esc(nonce)}">
    <input type="hidden" id="reset-channel" name="channel" value="${smsEnabled ? 'sms' : 'email'}">
    <div class="sub-tabs">
      ${smsEnabled ? `<div class="sub-tab active" id="tab-sms" onclick="switchReset('sms')">📱 短信验证码</div>` : ''}
      ${mailTransporter ? `<div class="sub-tab ${!smsEnabled ? 'active' : ''}" id="tab-email" onclick="switchReset('email')">📧 邮箱验证码</div>` : ''}
    </div>
    <div id="reset-sms-box" style="display:${smsEnabled ? 'block' : 'none'}">
      <label>绑定手机号 *</label>
      <div class="code-row">
        <input id="reset-phone" name="phone" placeholder="请输入11位手机号">
        <button type="button" class="btn sec" onclick="sendCode('sms','reset','reset-phone',this)">获取短信</button>
      </div>
    </div>
    <div id="reset-email-box" style="display:${smsEnabled ? 'none' : 'block'}">
      <label>绑定邮箱 *</label>
      <div class="code-row">
        <input id="reset-email" name="email" type="email" placeholder="请输入绑定邮箱">
        <button type="button" class="btn sec" onclick="sendCode('email','reset','reset-email',this)">获取邮件</button>
      </div>
    </div>
    <label>验证码 *</label>
    <input name="code" placeholder="请输入6位验证码" required>
    <div class="row2">
      <div><label>新密码 *</label><input name="password" type="password" placeholder="至少6位" required></div>
      <div><label>确认新密码 *</label><input name="password2" type="password" placeholder="再次输入新密码" required></div>
    </div>
    <button type="submit">重置密码</button>
  </form>` : `
  <form method="POST" action="/login">
    <input type="hidden" name="client_id" value="${esc(clientId)}">
    <input type="hidden" name="redirect_uri" value="${esc(redirectUri)}">
    <input type="hidden" name="state" value="${esc(state)}">
    <input type="hidden" name="nonce" value="${esc(nonce)}">
    <label>用户名 / 邮箱 / 手机号</label>
    <input id="login-username" name="username" placeholder="请输入 Akioi 账号" required autofocus>
    <label>密码</label>
    <input name="password" type="password" placeholder="请输入密码" required>
    <button type="submit">登录并授权</button>
    <div style="text-align:center;color:#94a3b8;font-size:12px;margin:12px 0">— 或使用安全密钥登录 —</div>
    <button type="button" class="btn sec" id="btn-webauthn-login" onclick="webauthnLogin()">🔑 使用安全密钥 / Passkey 登录</button>
  </form>`}
  <div class="foot">Akioi Unified Identity · Standard OAuth2 / OIDC</div>
</div>
<script>
function b64urlToBuf(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  var bin = atob(s), buf = new Uint8Array(bin.length);
  for (var i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
  return buf.buffer;
}
function bufToB64url(buf) {
  var bytes = new Uint8Array(buf), s = '';
  for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).split('+').join('-').split('/').join('_').replace(/=+$/, '');
}
async function webauthnLogin() {
  if (!window.PublicKeyCredential) return showMsg('当前浏览器不支持 WebAuthn 安全密钥', false);
  var btn = document.getElementById('btn-webauthn-login');
  btn.disabled = true; btn.textContent = '请在设备或密钥上验证...';
  try {
    var uname = (document.getElementById('login-username').value || '').trim();
    var r1 = await fetch('/api/webauthn/login/options', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: uname })
    });
    var d1 = await r1.json();
    if (!r1.ok || d1.error) throw new Error(d1.error || '获取验证参数失败');
    var opts = d1.options;
    opts.challenge = b64urlToBuf(opts.challenge);
    if (opts.allowCredentials) {
      opts.allowCredentials = opts.allowCredentials.map(function(c) { return Object.assign({}, c, { id: b64urlToBuf(c.id) }); });
    }
    var cred = await navigator.credentials.get({ publicKey: opts });
    var payload = {
      challengeId: d1.challengeId,
      client_id: ${JSON.stringify(clientId)},
      redirect_uri: ${JSON.stringify(redirectUri)},
      state: ${JSON.stringify(state)},
      nonce: ${JSON.stringify(nonce)},
      response: {
        id: cred.id,
        rawId: bufToB64url(cred.rawId),
        type: cred.type,
        response: {
          authenticatorData: bufToB64url(cred.response.authenticatorData),
          clientDataJSON: bufToB64url(cred.response.clientDataJSON),
          signature: bufToB64url(cred.response.signature),
          userHandle: cred.response.userHandle ? bufToB64url(cred.response.userHandle) : null
        }
      }
    };
    var r2 = await fetch('/api/webauthn/login/verify', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    var d2 = await r2.json();
    if (!r2.ok || d2.error) throw new Error(d2.error || '安全密钥验证失败');
    window.location.href = d2.redirectUrl || '/';
  } catch (e) {
    showMsg(e.message || '安全密钥登录已取消', false);
    btn.disabled = false; btn.textContent = '🔑 使用安全密钥 / Passkey 登录';
  }
}
function showMsg(text, ok) {
  var el = document.getElementById('js-alert');
  el.className = 'alert ' + (ok ? 'ok' : 'err');
  el.textContent = text;
  el.style.display = 'block';
}
function switchReset(ch) {
  document.getElementById('reset-channel').value = ch;
  var ts = document.getElementById('tab-sms'), te = document.getElementById('tab-email');
  if (ts) ts.className = 'sub-tab' + (ch === 'sms' ? ' active' : '');
  if (te) te.className = 'sub-tab' + (ch === 'email' ? ' active' : '');
  document.getElementById('reset-sms-box').style.display = ch === 'sms' ? 'block' : 'none';
  document.getElementById('reset-email-box').style.display = ch === 'email' ? 'block' : 'none';
}
async function sendCode(type, purpose, inputId, btn) {
  var val = (document.getElementById(inputId).value || '').trim();
  if (!val) return showMsg(type === 'sms' ? '请先输入手机号' : '请先输入邮箱', false);
  btn.disabled = true;
  var orig = btn.textContent;
  btn.textContent = '发送中...';
  try {
    var url = type === 'sms' ? '/api/send-sms-code' : '/api/send-email-code';
    var body = type === 'sms' ? { phone: val, purpose: purpose } : { email: val, purpose: purpose };
    var resp = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    var data = await resp.json();
    if (!resp.ok || data.error) {
      showMsg(data.error || '发送失败', false);
      btn.disabled = false;
      btn.textContent = orig;
      return;
    }
    showMsg(data.msg || '验证码已发送，5分钟内有效', true);
    var sec = 60;
    var timer = setInterval(function() {
      sec--;
      if (sec <= 0) { clearInterval(timer); btn.disabled = false; btn.textContent = orig; }
      else btn.textContent = sec + 's';
    }, 1000);
  } catch (e) {
    showMsg('网络错误：' + e.message, false);
    btn.disabled = false;
    btn.textContent = orig;
  }
}
</script></body></html>`;
}

function renderPortalPage(user, { msg = '', error = '', ncBind = '', ojBind = '', webauthnCreds = [] } = {}) {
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
  <h3 style="margin:20px 0 10px;font-size:15px">已绑定应用账号</h3>
  <div style="display:flex;flex-direction:column;gap:8px;margin-bottom:14px;font-size:13px;color:#475569">
    <div style="display:flex;align-items:center;gap:12px">
      ${ojBind ? `<span>🚀 Akioi OJ：<b>${esc(ojBind)}</b></span>
      <form method="POST" action="/unbind-oj" style="margin:0"><button type="submit" class="btn sm danger">解除绑定</button></form>` : '<span>🚀 Akioi OJ：尚未绑定（首次从 OJ 点击 SSO 登录时自动弹出绑定页）</span>'}
    </div>
    <div style="display:flex;align-items:center;gap:12px">
      ${ncBind ? `<span>☁️ Akioi 云盘：<b>${esc(ncBind)}</b></span>
      <form method="POST" action="/unbind-nextcloud" style="margin:0"><button type="submit" class="btn sm danger">解除绑定</button></form>` : '<span>☁️ Akioi 云盘：尚未绑定（首次从网盘点击 SSO 登录时自动弹出绑定页）</span>'}
    </div>
  </div>
  <h3 style="margin:20px 0 10px;font-size:15px">安全密钥 / Passkey 登录（WebAuthn）</h3>
  <div id="wa-msg" style="display:none"></div>
  <div style="display:flex;gap:8px;max-width:460px;margin-bottom:10px">
    <input id="wa-name" placeholder="密钥备注名（如：我的电脑 / YubiKey）" style="margin-bottom:0">
    <button type="button" class="btn sm" id="btn-wa-add" onclick="registerWebAuthn()" style="white-space:nowrap">➕ 添加安全密钥</button>
  </div>
  ${webauthnCreds.length ? `<table style="max-width:600px;margin-bottom:14px"><thead><tr><th>备注名</th><th>添加时间</th><th>操作</th></tr></thead><tbody>${webauthnCreds.map(c => `<tr><td>🔑 ${esc(c.device_name || '安全密钥')}</td><td>${esc(String(c.gmt_create).slice(0, 19))}</td><td><form method="POST" action="/api/webauthn/delete" style="margin:0"><input type="hidden" name="id" value="${esc(c.id)}"><button class="btn sm danger" type="submit">删除</button></form></td></tr>`).join('')}</tbody></table>` : '<div style="font-size:13px;color:#64748b;margin-bottom:14px">暂未绑定安全密钥，点击上方按钮即可绑定 Windows Hello / Touch ID / 硬件安全密钥。</div>'}
  <h3 style="margin:20px 0 10px;font-size:15px">修改登录密码</h3>
  <form method="POST" action="/change-password" style="max-width:460px">
    <div class="row2">
      <div><label>当前密码</label><input name="oldPassword" type="password" required></div>
      <div><label>新密码（至少6位）</label><input name="newPassword" type="password" required></div>
    </div>
    <button type="submit" class="btn sm">保存新密码</button>
  </form>
  <div class="foot">OIDC Discovery: <code>/.well-known/openid-configuration</code></div>
</div>
<script>
function b64urlToBuf(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  var bin = atob(s), buf = new Uint8Array(bin.length);
  for (var i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
  return buf.buffer;
}
function bufToB64url(buf) {
  var bytes = new Uint8Array(buf), s = '';
  for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).split('+').join('-').split('/').join('_').replace(/=+$/, '');
}
function waAlert(text, ok) {
  var el = document.getElementById('wa-msg');
  el.className = 'alert ' + (ok ? 'ok' : 'err');
  el.textContent = text; el.style.display = 'block';
}
async function registerWebAuthn() {
  if (!window.PublicKeyCredential) return waAlert('当前浏览器不支持 WebAuthn 安全密钥', false);
  var btn = document.getElementById('btn-wa-add');
  var name = (document.getElementById('wa-name').value || '').trim() || '安全密钥';
  btn.disabled = true; btn.textContent = '请在设备上验证...';
  try {
    var r1 = await fetch('/api/webauthn/register/options', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    var d1 = await r1.json();
    if (!r1.ok || d1.error) throw new Error(d1.error || '获取注册参数失败');
    var opts = d1.options;
    opts.challenge = b64urlToBuf(opts.challenge);
    opts.user.id = b64urlToBuf(opts.user.id);
    if (opts.excludeCredentials) {
      opts.excludeCredentials = opts.excludeCredentials.map(function(c) { return Object.assign({}, c, { id: b64urlToBuf(c.id) }); });
    }
    var cred = await navigator.credentials.create({ publicKey: opts });
    var payload = {
      challengeId: d1.challengeId,
      deviceName: name,
      response: {
        id: cred.id,
        rawId: bufToB64url(cred.rawId),
        type: cred.type,
        response: {
          attestationObject: bufToB64url(cred.response.attestationObject),
          clientDataJSON: bufToB64url(cred.response.clientDataJSON),
          transports: cred.response.getTransports ? cred.response.getTransports() : []
        }
      }
    };
    var r2 = await fetch('/api/webauthn/register/verify', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
    var d2 = await r2.json();
    if (!r2.ok || d2.error) throw new Error(d2.error || '绑定失败');
    window.location.href = '/?msg=' + encodeURIComponent('安全密钥「' + name + '」绑定成功');
  } catch (e) {
    waAlert(e.message || '已取消绑定', false);
    btn.disabled = false; btn.textContent = '➕ 添加安全密钥';
  }
}
</script></body></html>`;
}

app.get('/', async (req, res) => {
  const user = getSession(req);
  if (user) {
    const ncBind = await getNextcloudBind(user.uuid).catch(() => null);
    const ojBind = await getOjBind(user.uuid).catch(() => null);
    const [webauthnCreds] = await pool.query('SELECT id, device_name, gmt_create FROM sso_webauthn_cred WHERE uid = ? ORDER BY gmt_create DESC', [user.uuid]).catch(() => [[]]);
    return res.send(renderPortalPage(user, { msg: req.query.msg, error: req.query.error, ncBind: ncBind || '', ojBind: ojBind || '', webauthnCreds }));
  }
  const mode = ['register', 'reset'].includes(req.query.mode) ? req.query.mode : 'login';
  res.send(renderAuthPage({ mode, msg: req.query.msg, error: req.query.error }));
});

app.get('/authorize', async (req, res) => {
  try {
    const mode = ['register', 'reset'].includes(req.query.mode) ? req.query.mode : 'login';
    const clientId = String(req.query.client_id || '').trim();
    const redirectUri = String(req.query.redirect_uri || '').trim();
    const state = String(req.query.state || '');
    const nonce = String(req.query.nonce || '');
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
      return await authorizeOrBind(res, sess, clientId, redirectUri, state, nonce);
    }
    if (sess && !client) return res.redirect('/');
    res.send(renderAuthPage({ mode, clientName: client ? client.name : '', clientId, redirectUri, state, nonce }));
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
    const nonce = String(req.body.nonce || '');

    const [rows] = await pool.query(
      'SELECT uuid, username, password, status FROM user_info WHERE username = ? OR email = ? OR phone = ? LIMIT 1',
      [account, account, account]
    );
    const u = rows[0];
    if (!u || u.status !== 0 || (u.password !== md5(password) && u.password !== password)) {
      return res.status(401).send(renderAuthPage({ mode: 'login', clientId, redirectUri, state, nonce, error: '账号或密码错误' }));
    }
    const fullUser = await loadUserByUid(u.uuid);
    createSessionCookie(res, fullUser);

    if (clientId && redirectUri) {
      const [cRows] = await pool.query('SELECT * FROM sso_client WHERE client_id = ? AND status = 1 LIMIT 1', [clientId]);
      if (cRows[0] && isRedirectAllowed(cRows[0], redirectUri)) {
        return await authorizeOrBind(res, fullUser, clientId, redirectUri, state, nonce);
      }
    }
    res.redirect('/');
  } catch (e) {
    res.status(500).send('Login Error: ' + e.message);
  }
});

app.post('/api/webauthn/register/options', async (req, res) => {
  try {
    const sess = getSession(req);
    if (!sess) return res.status(401).json({ error: '请先登录' });
    const { rpName, rpID } = getWebAuthnRp(req);
    const [existing] = await pool.query('SELECT credential_id, transports FROM sso_webauthn_cred WHERE uid = ?', [sess.uuid]);
    const options = await generateRegistrationOptions({
      rpName,
      rpID,
      userID: new Uint8Array(Buffer.from(String(sess.uuid), 'utf8')),
      userName: sess.username,
      userDisplayName: sess.realname || sess.username,
      attestationType: 'none',
      excludeCredentials: existing.map(c => ({
        id: c.credential_id,
        transports: c.transports ? c.transports.split(',').filter(Boolean) : undefined
      })),
      authenticatorSelection: {
        residentKey: 'preferred',
        userVerification: 'preferred'
      }
    });
    const challengeId = randId(16);
    webauthnChallenges.set(challengeId, { challenge: options.challenge, uid: sess.uuid, exp: Date.now() + 5 * 60 * 1000 });
    res.json({ challengeId, options });
  } catch (e) {
    res.status(500).json({ error: '生成注册参数失败：' + e.message });
  }
});

app.post('/api/webauthn/register/verify', async (req, res) => {
  try {
    const sess = getSession(req);
    if (!sess) return res.status(401).json({ error: '请先登录' });
    const { challengeId, deviceName, response } = req.body || {};
    const entry = webauthnChallenges.get(challengeId);
    if (!entry || entry.exp < Date.now() || entry.uid !== sess.uuid) {
      return res.status(400).json({ error: '验证已过期，请重试' });
    }
    webauthnChallenges.delete(challengeId);
    const { rpID, origin } = getWebAuthnRp(req);
    const verification = await verifyRegistrationResponse({
      response,
      expectedChallenge: entry.challenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      requireUserVerification: false
    });
    if (!verification.verified || !verification.registrationInfo) {
      return res.status(400).json({ error: '安全密钥校验未通过' });
    }
    const { credentialID, credentialPublicKey, counter } = verification.registrationInfo;
    const credIdStr = typeof credentialID === 'string' ? credentialID : Buffer.from(credentialID).toString('base64url');
    const pubKeyB64 = Buffer.from(credentialPublicKey).toString('base64');
    const transports = Array.isArray(response && response.response && response.response.transports)
      ? response.response.transports.join(',') : '';
    await pool.query(
      'INSERT INTO sso_webauthn_cred (uid, credential_id, public_key, counter, transports, device_name) VALUES (?, ?, ?, ?, ?, ?)',
      [sess.uuid, credIdStr, pubKeyB64, counter || 0, transports, String(deviceName || '安全密钥').slice(0, 64)]
    );
    res.json({ ok: true });
  } catch (e) {
    res.status(400).json({ error: '绑定验证失败：' + e.message });
  }
});

app.post('/api/webauthn/delete', async (req, res) => {
  const sess = getSession(req);
  if (!sess) return res.redirect('/');
  await pool.query('DELETE FROM sso_webauthn_cred WHERE id = ? AND uid = ?', [Number(req.body.id || 0), sess.uuid]);
  res.redirect('/?msg=' + encodeURIComponent('已删除安全密钥'));
});

app.post('/api/webauthn/login/options', async (req, res) => {
  try {
    const { rpID } = getWebAuthnRp(req);
    const account = String((req.body && req.body.username) || '').trim();
    let allowCredentials = [];
    if (account) {
      const [uRows] = await pool.query(
        'SELECT uuid FROM user_info WHERE username = ? OR email = ? OR phone = ? LIMIT 1',
        [account, account, account]
      );
      if (uRows[0]) {
        const [creds] = await pool.query('SELECT credential_id, transports FROM sso_webauthn_cred WHERE uid = ?', [uRows[0].uuid]);
        if (!creds.length) return res.status(400).json({ error: '该账号尚未绑定安全密钥' });
        allowCredentials = creds.map(c => ({
          id: c.credential_id,
          transports: c.transports ? c.transports.split(',').filter(Boolean) : undefined
        }));
      }
    }
    const options = await generateAuthenticationOptions({
      rpID,
      allowCredentials,
      userVerification: 'preferred'
    });
    const challengeId = randId(16);
    webauthnChallenges.set(challengeId, { challenge: options.challenge, exp: Date.now() + 5 * 60 * 1000 });
    res.json({ challengeId, options });
  } catch (e) {
    res.status(500).json({ error: '获取安全密钥登录参数失败：' + e.message });
  }
});

app.post('/api/webauthn/login/verify', async (req, res) => {
  try {
    const { challengeId, response, client_id: clientId, redirect_uri: redirectUri, state, nonce } = req.body || {};
    const entry = webauthnChallenges.get(challengeId);
    if (!entry || entry.exp < Date.now()) {
      return res.status(400).json({ error: '登录验证已过期，请重试' });
    }
    webauthnChallenges.delete(challengeId);
    const credId = String((response && response.id) || '');
    const [rows] = await pool.query('SELECT * FROM sso_webauthn_cred WHERE credential_id = ? LIMIT 1', [credId]);
    if (!rows[0]) return res.status(401).json({ error: '未找到对应的安全密钥记录' });
    const credRow = rows[0];
    const { rpID, origin } = getWebAuthnRp(req);
    const verification = await verifyAuthenticationResponse({
      response,
      expectedChallenge: entry.challenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      requireUserVerification: false,
      authenticator: {
        credentialID: credRow.credential_id,
        credentialPublicKey: new Uint8Array(Buffer.from(credRow.public_key, 'base64')),
        counter: Number(credRow.counter || 0),
        transports: credRow.transports ? credRow.transports.split(',').filter(Boolean) : undefined
      }
    });
    if (!verification.verified) return res.status(401).json({ error: '安全密钥验证失败' });
    await pool.query('UPDATE sso_webauthn_cred SET counter = ? WHERE id = ?', [verification.authenticationInfo.newCounter, credRow.id]);

    const fullUser = await loadUserByUid(credRow.uid);
    if (!fullUser || fullUser.status !== 0) return res.status(403).json({ error: '账号已被禁用' });
    createSessionCookie(res, fullUser);

    if (clientId && redirectUri) {
      const qs = `client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&state=${encodeURIComponent(state || '')}&nonce=${encodeURIComponent(nonce || '')}`;
      return res.json({ ok: true, redirectUrl: `/authorize?${qs}` });
    }
    res.json({ ok: true, redirectUrl: '/' });
  } catch (e) {
    res.status(400).json({ error: '安全密钥登录失败：' + e.message });
  }
});

app.post('/api/send-email-code', async (req, res) => {
  try {
    if (!mailTransporter) return res.status(400).json({ error: '邮箱服务未配置' });
    const email = String(req.body.email || '').trim().toLowerCase();
    const purpose = req.body.purpose === 'reset' ? 'reset_email' : 'register_email';
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: '请输入有效的邮箱地址' });

    const key = `${purpose}:${email}`;
    const prev = verifyCodes.get(key);
    if (prev && Date.now() - prev.sentAt < 60 * 1000) {
      return res.status(429).json({ error: '发送过于频繁，请 60 秒后再试' });
    }
    if (purpose === 'register_email') {
      const [exist] = await pool.query('SELECT uuid FROM user_info WHERE email = ? LIMIT 1', [email]);
      if (exist.length) return res.status(400).json({ error: '该邮箱已被注册' });
    } else {
      const [exist] = await pool.query('SELECT uuid FROM user_info WHERE email = ? LIMIT 1', [email]);
      if (!exist.length) return res.status(404).json({ error: '未找到绑定该邮箱的账号' });
    }
    const code = gen6Code();
    await sendVerifyEmail(email, code, purpose === 'reset_email' ? 'Akioi 重置密码验证码' : 'Akioi 注册验证码');
    verifyCodes.set(key, { code, exp: Date.now() + 5 * 60 * 1000, sentAt: Date.now() });
    res.json({ msg: '邮箱验证码已发送，请查收邮件（5分钟内有效）' });
  } catch (e) {
    res.status(500).json({ error: '邮件发送失败：' + e.message });
  }
});

app.post('/api/send-sms-code', async (req, res) => {
  try {
    if (!smsEnabled) return res.status(400).json({ error: '短信服务未配置' });
    const phone = String(req.body.phone || '').trim();
    const purpose = req.body.purpose === 'register' ? 'register_sms' : 'reset_sms';
    if (!/^1\d{10}$/.test(phone)) return res.status(400).json({ error: '请输入有效的 11 位手机号' });

    const key = `${purpose}:${phone}`;
    const prev = verifyCodes.get(key);
    if (prev && Date.now() - prev.sentAt < 60 * 1000) {
      return res.status(429).json({ error: '发送过于频繁，请 60 秒后再试' });
    }
    if (purpose === 'reset_sms') {
      const [exist] = await pool.query('SELECT uuid FROM user_info WHERE phone = ? LIMIT 1', [phone]);
      if (!exist.length) return res.status(404).json({ error: '未找到绑定该手机号的账号' });
    }
    const code = gen6Code();
    await sendAliyunSms(phone, code, ALIYUN_SMS_RESET_TEMPLATE_CODE);
    verifyCodes.set(key, { code, exp: Date.now() + 5 * 60 * 1000, sentAt: Date.now() });
    res.json({ msg: '短信验证码已发送，请注意查收（5分钟内有效）' });
  } catch (e) {
    res.status(500).json({ error: '短信发送失败：' + e.message });
  }
});

app.post('/reset-password', async (req, res) => {
  try {
    const channel = req.body.channel === 'email' ? 'email' : 'sms';
    const phone = String(req.body.phone || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const code = String(req.body.code || '').trim();
    const password = String(req.body.password || '');
    const password2 = String(req.body.password2 || '');
    const clientId = String(req.body.client_id || '').trim();
    const redirectUri = String(req.body.redirect_uri || '').trim();
    const state = String(req.body.state || '');

    const fail = (error) => res.status(400).send(renderAuthPage({ mode: 'reset', clientId, redirectUri, state, error }));
    if (password.length < 6) return fail('新密码长度不能少于 6 位');
    if (password !== password2) return fail('两次输入的新密码不一致');

    if (channel === 'sms') {
      if (!/^1\d{10}$/.test(phone)) return fail('请输入有效的 11 位手机号');
      if (!checkCode('reset_sms', phone, code)) return fail('短信验证码错误或已过期');
      const [rows] = await pool.query('SELECT uuid FROM user_info WHERE phone = ? LIMIT 1', [phone]);
      if (!rows.length) return fail('未找到绑定该手机号的账号');
      await pool.query('UPDATE user_info SET password = ? WHERE uuid = ?', [md5(password), rows[0].uuid]);
    } else {
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return fail('请输入有效的邮箱地址');
      if (!checkCode('reset_email', email, code)) return fail('邮箱验证码错误或已过期');
      const [rows] = await pool.query('SELECT uuid FROM user_info WHERE email = ? LIMIT 1', [email]);
      if (!rows.length) return fail('未找到绑定该邮箱的账号');
      await pool.query('UPDATE user_info SET password = ? WHERE uuid = ?', [md5(password), rows[0].uuid]);
    }
    res.send(renderAuthPage({ mode: 'login', clientId, redirectUri, state, msg: '密码重置成功，请使用新密码登录' }));
  } catch (e) {
    res.status(500).send('Reset Password Error: ' + e.message);
  }
});

app.post('/register', async (req, res) => {
  try {
    const username = String(req.body.username || '').trim();
    const realname = String(req.body.realname || '').trim();
    const phone = String(req.body.phone || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase() || null;
    const emailCode = String(req.body.emailCode || '').trim();
    const password = String(req.body.password || '');
    const password2 = String(req.body.password2 || '');
    const clientId = String(req.body.client_id || '').trim();
    const redirectUri = String(req.body.redirect_uri || '').trim();
    const state = String(req.body.state || '');

    const fail = (error) => res.status(400).send(renderAuthPage({ mode: 'register', clientId, redirectUri, state, error }));
    if (username.length < 3 || username.length > 20) return fail('用户名长度需在 3~20 位之间');
    if (!realname) return fail('请填写真实姓名');
    if (!/^1\d{10}$/.test(phone)) return fail('请输入有效的 11 位手机号');
    if (mailTransporter) {
      if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return fail('请输入有效的邮箱地址');
      if (!checkCode('register_email', email, emailCode)) return fail('邮箱验证码错误或已过期');
    }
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
        return await authorizeOrBind(res, fullUser, clientId, redirectUri, state, String(req.body.nonce || ''));
      }
    }
    res.redirect('/?msg=' + encodeURIComponent('注册成功，已自动登录 Akioi 账号中心'));
  } catch (e) {
    res.status(500).send('Register Error: ' + e.message);
  }
});

app.post('/bind-nextcloud', async (req, res) => {
  try {
    const sess = getSession(req);
    if (!sess) return res.redirect('/');
    const action = req.body.action === 'create' ? 'create' : 'bind';
    const clientId = String(req.body.client_id || 'nextcloud').trim();
    const redirectUri = String(req.body.redirect_uri || '').trim();
    const state = String(req.body.state || '');
    const nonce = String(req.body.nonce || '');

    let targetNcUser = '';
    if (action === 'bind') {
      const ncUser = String(req.body.nc_username || '').trim();
      const ncPass = String(req.body.nc_password || '');
      if (!ncUser || !ncPass) {
        return res.status(400).send(renderBindNextcloudPage({ user: sess, clientId, redirectUri, state, nonce, error: '请输入网盘用户名和密码' }));
      }
      const check = await verifyNextcloudCredentials(ncUser, ncPass);
      if (!check.ok) {
        return res.status(401).send(renderBindNextcloudPage({ user: sess, clientId, redirectUri, state, nonce, error: check.error }));
      }
      targetNcUser = check.id;
    } else {
      targetNcUser = `akioi_${sess.username}`;
    }

    const [conflict] = await pool.query('SELECT uid FROM sso_nextcloud_bind WHERE nc_username = ? AND uid != ? LIMIT 1', [targetNcUser, sess.uuid]);
    if (conflict.length) {
      return res.status(409).send(renderBindNextcloudPage({ user: sess, clientId, redirectUri, state, nonce, error: `网盘账号「${targetNcUser}」已被其他 Akioi 账号绑定` }));
    }

    await pool.query(
      'INSERT INTO sso_nextcloud_bind (uid, nc_username) VALUES (?, ?) ON DUPLICATE KEY UPDATE nc_username = VALUES(nc_username)',
      [sess.uuid, targetNcUser]
    );

    if (clientId && redirectUri) {
      const [cRows] = await pool.query('SELECT * FROM sso_client WHERE client_id = ? AND status = 1 LIMIT 1', [clientId]);
      if (cRows[0] && isRedirectAllowed(cRows[0], redirectUri)) {
        return issueCodeAndRedirect(res, sess, clientId, redirectUri, state, nonce, targetNcUser);
      }
    }
    res.redirect('/?msg=' + encodeURIComponent(`已成功绑定网盘账号：${targetNcUser}`));
  } catch (e) {
    res.status(500).send('Bind Nextcloud Error: ' + e.message);
  }
});

app.post('/unbind-nextcloud', async (req, res) => {
  const sess = getSession(req);
  if (!sess) return res.redirect('/');
  await pool.query('DELETE FROM sso_nextcloud_bind WHERE uid = ?', [sess.uuid]);
  res.redirect('/?msg=' + encodeURIComponent('已解除网盘账号绑定'));
});

app.post('/bind-oj', async (req, res) => {
  try {
    const sess = getSession(req);
    if (!sess) return res.redirect('/');
    const action = req.body.action === 'self' ? 'self' : 'bind';
    const clientId = String(req.body.client_id || 'akioi-oj').trim();
    const redirectUri = String(req.body.redirect_uri || '').trim();
    const state = String(req.body.state || '');
    const nonce = String(req.body.nonce || '');

    let targetOjUser = '';
    if (action === 'bind') {
      const ojUser = String(req.body.oj_username || '').trim();
      const ojPass = String(req.body.oj_password || '');
      if (!ojUser || !ojPass) {
        return res.status(400).send(renderBindOjPage({ user: sess, clientId, redirectUri, state, nonce, error: '请输入 OJ 用户名和密码' }));
      }
      const [rows] = await pool.query(
        'SELECT username, password, status FROM user_info WHERE username = ? OR email = ? OR phone = ? LIMIT 1',
        [ojUser, ojUser, ojUser]
      );
      const u = rows[0];
      if (!u || u.status !== 0 || (u.password !== md5(ojPass) && u.password !== ojPass)) {
        return res.status(401).send(renderBindOjPage({ user: sess, clientId, redirectUri, state, nonce, error: 'OJ 用户名或密码错误' }));
      }
      targetOjUser = u.username;
    } else {
      targetOjUser = sess.username;
    }

    const [conflict] = await pool.query('SELECT uid FROM sso_oj_bind WHERE oj_username = ? AND uid != ? LIMIT 1', [targetOjUser, sess.uuid]);
    if (conflict.length) {
      return res.status(409).send(renderBindOjPage({ user: sess, clientId, redirectUri, state, nonce, error: `OJ 账号「${targetOjUser}」已被其他统一账号绑定` }));
    }

    await pool.query(
      'INSERT INTO sso_oj_bind (uid, oj_username) VALUES (?, ?) ON DUPLICATE KEY UPDATE oj_username = VALUES(oj_username)',
      [sess.uuid, targetOjUser]
    );

    if (clientId && redirectUri) {
      const [cRows] = await pool.query('SELECT * FROM sso_client WHERE client_id = ? AND status = 1 LIMIT 1', [clientId]);
      if (cRows[0] && isRedirectAllowed(cRows[0], redirectUri)) {
        return issueCodeAndRedirect(res, sess, clientId, redirectUri, state, nonce, targetOjUser);
      }
    }
    res.redirect('/?msg=' + encodeURIComponent(`已成功绑定 OJ 账号：${targetOjUser}`));
  } catch (e) {
    res.status(500).send('Bind OJ Error: ' + e.message);
  }
});

app.post('/unbind-oj', async (req, res) => {
  const sess = getSession(req);
  if (!sess) return res.redirect('/');
  await pool.query('DELETE FROM sso_oj_bind WHERE uid = ?', [sess.uuid]);
  res.redirect('/?msg=' + encodeURIComponent('已解除 OJ 账号绑定'));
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
    const isHttps = req.socket && req.socket.encrypted;
    const proto = req.headers['x-forwarded-proto'] || (isHttps ? 'https' : 'http');
    const issuer = `${proto}://${req.headers.host}`;
    const mappedUsername = entry.mappedUsername || user.username;
    const accessToken = jwt.sign({ sub: user.uuid, username: mappedUsername, roles: user.roles }, JWT_SECRET, { expiresIn: '24h' });
    const idPayload = {
      iss: issuer,
      sub: entry.mappedUsername ? `${clientId}:${entry.mappedUsername}` : user.uuid,
      aud: clientId,
      preferred_username: mappedUsername,
      username: mappedUsername,
      name: user.realname || mappedUsername,
      email: user.email || ''
    };
    if (entry.nonce) idPayload.nonce = entry.nonce;
    const idToken = jwt.sign(idPayload, OIDC_PRIV_KEY, { algorithm: 'RS256', keyid: OIDC_KID, expiresIn: '24h' });
    res.json({ access_token: accessToken, id_token: idToken, token_type: 'Bearer', expires_in: 86400, scope: 'openid profile email' });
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
    const mappedUsername = payload.username || u.username;
    res.json({
      sub: mappedUsername !== u.username ? `nc:${mappedUsername}` : u.uuid,
      preferred_username: mappedUsername,
      username: mappedUsername,
      name: u.realname || mappedUsername,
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

if (INTERNAL_HTTP_PORT > 0) {
  http.createServer(app)
    .listen(INTERNAL_HTTP_PORT, () => console.log(`Akioi SSO (Internal HTTP) listening on :${INTERNAL_HTTP_PORT}`));
}

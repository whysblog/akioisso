# Akioi SSO Client SDK (`akioisso`)

Akioi 统一单点登录（标准 OAuth2 / OIDC）客户端 SDK 与接入指南。

## 1. 标准 OAuth2 / OIDC 端点（无需额外开放外网端口）

- **OIDC Discovery**：`https://fastoj.akioi.top/api/oauth/.well-known/openid-configuration`
- **Authorization Endpoint**：`https://fastoj.akioi.top/sso/login`
- **Token Endpoint**：`https://fastoj.akioi.top/api/oauth/token`
- **UserInfo Endpoint**：`https://fastoj.akioi.top/api/oauth/userinfo`

> 在 Akioi 全站平台后台 **「单点登录 (SSO/OAuth2)」**（`/admin/sso`）中注册新应用即可获取 `client_id` 和 `client_secret`。

## 2. Web 前端接入示例

```html
<script src="akioi-sso-client.js"></script>
<script>
  const sso = new AkioiSSO({
    ssoOrigin: 'https://fastoj.akioi.top',
    clientId: 'your-client-id',
    clientSecret: 'your-client-secret'
  });

  // 1. 页面加载时处理回调并获取用户信息
  sso.handleCallback().then(() => sso.getUserInfo()).then(user => {
    if (!user) {
      // 2. 未登录时跳转 Akioi 统一登录页
      sso.login();
    } else {
      console.log('已登录 Akioi 用户：', user);
    }
  });
</script>
```

## 3. 第三方应用接入（Nextcloud / Grafana / Gitea 等）

以 **Nextcloud (`user_oidc`)** 为例：
1. 在 Akioi 后台 `/admin/sso` 新建应用（如 `client_id = nextcloud`，回调白名单填 `https://fastdownload.akioi.top/apps/user_oidc/code`）。
2. 在 Nextcloud 后台 OpenID Connect 设置中填入：
   - **Discovery endpoint**：`https://fastoj.akioi.top/api/oauth/.well-known/openid-configuration`
   - **Client ID / Client Secret**：填入上一步生成的凭据
   - **Scope**：`openid profile email`

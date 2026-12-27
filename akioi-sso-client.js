/**
 * Akioi SSO (OAuth2 / OIDC) Lightweight Client SDK
 * Repository: https://github.com/whysblog/akioisso
 */
(function (global) {
  function AkioiSSO(options) {
    this.ssoOrigin = (options.ssoOrigin || 'https://fastoj.akioi.top').replace(/\/$/, '');
    this.clientId = options.clientId;
    this.clientSecret = options.clientSecret || '';
    this.redirectUri = options.redirectUri || (window.location.origin + window.location.pathname);
    this.tokenKey = options.tokenKey || 'akioi_sso_token';
  }

  AkioiSSO.prototype.getToken = function () {
    return localStorage.getItem(this.tokenKey) || localStorage.getItem('token') || '';
  };

  AkioiSSO.prototype.setToken = function (token) {
    if (token) localStorage.setItem(this.tokenKey, token);
  };

  AkioiSSO.prototype.logout = function () {
    localStorage.removeItem(this.tokenKey);
    localStorage.removeItem('token');
  };

  /** Redirect browser to Akioi unified SSO login page */
  AkioiSSO.prototype.login = function (state) {
    var s = state || Math.random().toString(36).slice(2, 10);
    sessionStorage.setItem('akioi_sso_state', s);
    var url = this.ssoOrigin + '/sso/login'
      + '?client_id=' + encodeURIComponent(this.clientId)
      + '&redirect_uri=' + encodeURIComponent(this.redirectUri)
      + '&state=' + encodeURIComponent(s);
    window.location.href = url;
  };

  /** Exchange ?code=... from callback URL for access_token */
  AkioiSSO.prototype.handleCallback = function () {
    var self = this;
    var params = new URLSearchParams(window.location.search);
    var code = params.get('code');
    if (!code) return Promise.resolve(null);

    return fetch(this.ssoOrigin + '/api/oauth/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        code: code,
        client_id: this.clientId,
        client_secret: this.clientSecret
      })
    }).then(function (r) { return r.json(); }).then(function (data) {
      if (data && data.access_token) {
        self.setToken(data.access_token);
        // Clean code/state from URL
        params.delete('code');
        params.delete('state');
        var cleanUrl = window.location.pathname + (params.toString() ? '?' + params.toString() : '') + window.location.hash;
        window.history.replaceState({}, document.title, cleanUrl);
        return data;
      }
      throw new Error((data && data.error_description) || 'SSO token exchange failed');
    });
  };

  /** Fetch current user profile from OIDC userinfo endpoint */
  AkioiSSO.prototype.getUserInfo = function () {
    var token = this.getToken();
    if (!token) return Promise.resolve(null);
    return fetch(this.ssoOrigin + '/api/oauth/userinfo', {
      headers: { 'Authorization': 'Bearer ' + token }
    }).then(function (r) { return r.json(); }).then(function (u) {
      if (u && u.sub) return u;
      return null;
    });
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = AkioiSSO;
  } else {
    global.AkioiSSO = AkioiSSO;
  }
})(typeof window !== 'undefined' ? window : this);

//! Operator sign-in through a sign-in provider (`--admin-sign-in-provider`;
//! docs/operations/admin-console.md "Sign-in through a sign-in provider").
//! The console sends the operator to the provider the accounts already use
//! (the federated flow, purpose "operator"). The verified email its
//! id_token carries, if it is one of `--admin-sign-in-operators`, is kept
//! in a signed cookie, and a request carrying that cookie is treated as the
//! admin token would be, with that email in the audit log.
//!
//! No account is involved: an operator needs none, and an account whose
//! identity has that email gets nothing from it.
//!
//! The cookie is ambient, so it counts only under the rules a proxy's
//! login does ([`crate::admin_proxy`]): never next to an Authorization
//! header, and never on a request a browser marks as another site's. It
//! holds no secret and is checked against the current list on every
//! request, so taking an email off the list (a restart) ends its sign-in.

use crate::admin_proxy::ProxyIdentity;
use crate::oauth::util as ou;
use axum::http::{header, HeaderMap, HeaderValue, Method, Uri};
use std::sync::Arc;

pub const COOKIE: &str = "vlpds-operator";
/// How long one sign-in lasts: a working day.
pub const TTL: i64 = 12 * 3600;
/// Longest email kept.
const MAX_LOGIN: usize = 256;

#[derive(Clone, Debug)]
pub struct Settings {
    /// The sign-in provider's id (`vlpds.admin.putSignInProvider`).
    pub provider: String,
    /// Lowercase emails.
    pub operators: Vec<String>,
}

impl Settings {
    pub fn parse(provider: &str, operators: &[String]) -> anyhow::Result<Settings> {
        let provider = provider.trim().to_string();
        anyhow::ensure!(!provider.is_empty(), "--admin-sign-in-provider: names no provider");
        let operators: Vec<String> =
            operators.iter().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()).collect();
        anyhow::ensure!(
            !operators.is_empty(),
            "--admin-sign-in-provider needs --admin-sign-in-operators (the emails allowed in)"
        );
        for o in &operators {
            anyhow::ensure!(
                o.contains('@') && o.len() <= MAX_LOGIN && !o.chars().any(|c| c.is_control() || c.is_whitespace()),
                "--admin-sign-in-operators: {o:?} is not an email address"
            );
        }
        Ok(Settings { provider, operators })
    }

    /// The operator an email is, in the list's own spelling. Emails compare
    /// without case: a provider may send `Alice@Example.com`.
    pub fn operator(&self, email: &str) -> Option<&str> {
        let e = email.trim().to_ascii_lowercase();
        self.operators.iter().find(|o| **o == e).map(String::as_str)
    }
}

fn key(jwt_secret: &str) -> [u8; 32] {
    ou::derive_secret(jwt_secret, "operator-sign-in")
}

fn mac(jwt_secret: &str, body: &str) -> String {
    ou::b64u(ou::hmac_sha256(&key(jwt_secret), &[body.as_bytes()]))
}

/// The cookie's value for `login`, good until `now + TTL`.
pub fn mint(jwt_secret: &str, login: &str, now: i64) -> String {
    let body = ou::b64u(format!("{}\n{login}", now + TTL));
    format!("{body}.{}", mac(jwt_secret, &body))
}

/// The login a cookie value names, if this server signed it and it is current.
pub fn read(jwt_secret: &str, value: &str, now: i64) -> Option<String> {
    let (body, sig) = value.split_once('.')?;
    if !crate::auth::ct_eq(sig.as_bytes(), mac(jwt_secret, body).as_bytes()) {
        return None;
    }
    let text = String::from_utf8(ou::b64u_decode(body)?).ok()?;
    let (exp, login) = text.split_once('\n')?;
    (exp.parse::<i64>().ok()? > now).then(|| login.to_string())
}

fn cookie_value(headers: &HeaderMap) -> Option<&str> {
    headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).find_map(|p| {
        let (k, v) = p.trim().split_once('=')?;
        (k == COOKIE).then_some(v)
    })
}

fn set_cookie(value: &str, max_age: i64, https: bool) -> HeaderValue {
    let secure = if https { "; Secure" } else { "" };
    HeaderValue::from_str(&format!("{COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}"))
        .unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// The Set-Cookie header that signs `login` in on this browser.
pub fn sign_in_cookie(jwt_secret: &str, login: &str, now: i64, https: bool) -> HeaderValue {
    set_cookie(&mint(jwt_secret, login, now), TTL, https)
}

/// The Set-Cookie header that signs this browser out.
pub fn sign_out_cookie(https: bool) -> HeaderValue {
    set_cookie("", 0, https)
}

/// What one XRPC request's cookie makes it. None: no sign-in (no cookie,
/// not ours, expired, an email no longer on the list, or an Authorization
/// header, which token auth answers).
pub fn identify(
    s: &Settings,
    jwt_secret: &str,
    https: bool,
    headers: &HeaderMap,
    method: &Method,
    uri: &Uri,
    now: i64,
) -> Option<ProxyIdentity> {
    if !uri.path().starts_with("/xrpc/") || headers.contains_key(header::AUTHORIZATION) {
        return None;
    }
    let login = read(jwt_secret, cookie_value(headers)?, now)?;
    let login: Arc<str> = s.operator(&login)?.into();
    let scheme = if https { "https" } else { "http" };
    Some(match crate::admin_proxy::same_origin(headers, method, uri, scheme) {
        Ok(()) => ProxyIdentity::Provider(login),
        Err(why) => ProxyIdentity::Refused(why),
    })
}

/// On every client listener: the cookie becomes a [`ProxyIdentity`]
/// extension, unless the admin listener's proxy already named an operator.
pub async fn layer(
    axum::extract::State(app): axum::extract::State<Arc<crate::xrpc::App>>,
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if let Some(s) = app.config.admin_sign_in.as_deref() {
        let named = req.extensions().get::<ProxyIdentity>().is_some_and(|p| p.operator().is_some());
        if !named {
            let https = app.public_url.starts_with("https://");
            let id = identify(s, &app.config.jwt_secret, https, req.headers(), req.method(), req.uri(), ou::now_secs());
            // a proxy's refusal (a login it doesn't list) gives way to a sign-in here
            let replace =
                matches!(id, Some(ProxyIdentity::Provider(_))) || req.extensions().get::<ProxyIdentity>().is_none();
            if let (Some(id), true) = (id, replace) {
                req.extensions_mut().insert(id);
            }
        }
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "a-test-secret-that-is-long-enough";
    const ALICE: &str = "alice@example.com";
    const SESSION: &str = "/xrpc/vlpds.admin.getSession";

    fn settings() -> Settings {
        Settings::parse("okta", &[" Alice@Example.com ".into()]).unwrap()
    }

    fn headers(cookie: &str, pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_static("pds.example.com:8443"));
        h.insert(header::COOKIE, HeaderValue::from_str(&format!("vlpds-device=d1; {COOKIE}={cookie}")).unwrap());
        for (k, v) in pairs {
            h.insert(axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(), HeaderValue::from_str(v).unwrap());
        }
        h
    }

    fn id(cookie: &str, pairs: &[(&str, &str)], m: Method, u: &str, now: i64) -> Option<ProxyIdentity> {
        identify(&settings(), SECRET, true, &headers(cookie, pairs), &m, &u.parse().unwrap(), now)
    }

    #[test]
    fn settings_need_a_provider_and_emails() {
        assert!(Settings::parse("", &[ALICE.into()]).is_err());
        assert!(Settings::parse("okta", &[]).is_err());
        assert!(Settings::parse("okta", &[" ".into()]).is_err());
        assert!(Settings::parse("okta", &["alice".into()]).is_err());
        let s = settings();
        assert_eq!(s.operators, [ALICE]);
        assert_eq!(s.operator("ALICE@example.COM"), Some(ALICE));
        assert_eq!(s.operator("mallory@example.com"), None);
    }

    #[test]
    fn a_cookie_is_ours_current_and_on_the_list() {
        let c = mint(SECRET, ALICE, 1000);
        let op = Some(ProxyIdentity::Provider(ALICE.into()));
        assert_eq!(id(&c, &[], Method::GET, SESSION, 1000), op);
        assert_eq!(id(&c, &[], Method::GET, SESSION, 1000 + TTL - 1), op);
        assert_eq!(id(&c, &[], Method::GET, SESSION, 1000 + TTL), None, "expired");
        assert_eq!(id(&mint("another-secret", ALICE, 1000), &[], Method::GET, SESSION, 1000), None);
        assert_eq!(id(&mint(SECRET, "mallory@example.com", 1000), &[], Method::GET, SESSION, 1000), None);
        // a later expiry, or another login, under the old signature
        let (_, sig) = c.split_once('.').unwrap();
        for forged in [format!("{}\n{ALICE}", 1000 + 2 * TTL), format!("{}\nmallory@example.com", 1000 + TTL)] {
            assert_eq!(id(&format!("{}.{sig}", ou::b64u(forged)), &[], Method::GET, SESSION, 1000), None);
        }
        for junk in ["", "x", "x.y", "."] {
            assert_eq!(id(junk, &[], Method::GET, SESSION, 1000), None, "{junk:?}");
        }
        // token auth answers a request that brings one, and pages are nobody's
        assert_eq!(id(&c, &[("authorization", "Basic x")], Method::GET, SESSION, 1000), None);
        assert_eq!(id(&c, &[], Method::GET, "/admin/accounts", 1000), None);
    }

    #[test]
    fn another_site_cannot_use_the_cookie() {
        let c = mint(SECRET, ALICE, 1000);
        let w = "/xrpc/vlpds.admin.revokeSessions";
        let refused = |r: Option<ProxyIdentity>| matches!(r, Some(ProxyIdentity::Refused(_)));
        let op = Some(ProxyIdentity::Provider(ALICE.into()));
        assert_eq!(id(&c, &[("sec-fetch-site", "same-origin")], Method::POST, w, 1000), op);
        // the console on the admin listener's port is its own origin
        assert_eq!(id(&c, &[("origin", "https://pds.example.com:8443")], Method::POST, w, 1000), op);
        assert!(refused(id(&c, &[], Method::POST, w, 1000)));
        assert!(refused(id(&c, &[("origin", "https://pds.example.com")], Method::POST, w, 1000)));
        assert!(refused(id(&c, &[("origin", "http://pds.example.com:8443")], Method::POST, w, 1000)));
        assert!(refused(id(&c, &[("sec-fetch-site", "same-site")], Method::POST, w, 1000)));
        assert!(refused(id(&c, &[("sec-fetch-site", "cross-site")], Method::GET, SESSION, 1000)));
        assert!(refused(id(&c, &[("sec-fetch-site", "none")], Method::GET, SESSION, 1000)));
    }
}

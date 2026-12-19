//! Third-party sign-in over OpenID Connect (docs/federated-sign-in.html):
//! operator-configured providers ([`config`]) and the relying-party side of
//! the code flow ([`oidc`]). The HTTP surface, rows and sign-in glue are in
//! `crate::xrpc::federated`.

pub mod config;
pub mod oidc;

use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Everything a node keeps for it: the providers and the OIDC caches.
#[derive(Default)]
pub struct Federated {
    pub providers: Arc<config::Providers>,
    pub oidc: oidc::Oidc,
}

/// The identity's key: SHA-256 over the issuer, a zero byte and the subject.
pub fn identity_hash(iss: &str, sub: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(iss.as_bytes());
    h.update([0u8]);
    h.update(sub.as_bytes());
    h.finalize().into()
}

/// What a session records as the identity that signed it in, the size of a
/// passkey's `pk:` reference.
pub fn auth_ref(iss: &str, sub: &str) -> String {
    format!("fed:{}", hex::encode(&identity_hash(iss, sub)[..12]))
}

/// The credential references in a session's `auth_cred`: one, or a
/// provider's and the passkey that was its second factor.
pub fn cred_refs(auth_cred: Option<&str>) -> impl Iterator<Item = &str> {
    auth_cred.into_iter().flat_map(|c| c.split(' ')).filter(|r| !r.is_empty())
}

/// Whether a session with `auth_cred` was signed in with `r`.
pub fn signed_in_with(auth_cred: Option<&str>, r: &str) -> bool {
    cred_refs(auth_cred).any(|x| x == r)
}

/// What starts the `state` of a sign-in another service started itself and
/// this server only passes on ([`callback_relays`]). No state made here has
/// a dot in it.
pub const RELAY_STATE: &str = "relay.";

/// `--federated-callback-relay`: each value is `<provider id>=<https
/// address>`, the address with no query or fragment of its own.
pub fn callback_relays(values: &[String]) -> Result<std::collections::HashMap<String, String>, String> {
    let bad = |v: &str, why: &str| format!("--federated-callback-relay \"{v}\": {why}");
    let mut out = std::collections::HashMap::new();
    for v in values.iter().map(|v| v.trim()).filter(|v| !v.is_empty()) {
        let (id, to) = v.split_once('=').ok_or_else(|| bad(v, "expected <provider id>=<https address>"))?;
        let u = reqwest::Url::parse(to).map_err(|_| bad(v, "the address is not a URL"))?;
        let plain = u.username().is_empty() && u.password().is_none() && u.query().is_none() && u.fragment().is_none();
        if u.scheme() != "https" || !plain {
            return Err(bad(v, "the address is https://<host>/<path>, with no query"));
        }
        if id.is_empty() || out.insert(id.to_string(), u.to_string()).is_some() {
            return Err(bad(v, "a provider id is given once"));
        }
    }
    Ok(out)
}

/// Where a redirect to this server's callback goes instead, if the sign-in
/// was another service's: the relay address with the redirect's own query.
pub fn relayed(relays: &std::collections::HashMap<String, String>, provider: &str, query: &str) -> Option<String> {
    let to = relays.get(provider)?;
    let state = form_urlencoded_state(query)?;
    state.starts_with(RELAY_STATE).then(|| format!("{to}?{query}"))
}

fn form_urlencoded_state(query: &str) -> Option<String> {
    reqwest::Url::parse(&format!("http://x/?{query}"))
        .ok()?
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relays() {
        let parse = |v: &[&str]| callback_relays(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let r = parse(&["okta=https://home.example/_signed-in"]).unwrap();
        assert_eq!(
            relayed(&r, "okta", "code=abc&state=relay.xyz").as_deref(),
            Some("https://home.example/_signed-in?code=abc&state=relay.xyz")
        );
        assert_eq!(relayed(&r, "okta", "code=abc&state=xyz"), None, "this server's own sign-in");
        assert_eq!(relayed(&r, "okta", "code=relay.abc"), None);
        assert_eq!(relayed(&r, "other", "code=abc&state=relay.xyz"), None);
        for bad in [
            "okta",
            "okta=http://home.example/back",
            "okta=https://home.example/back?x=1",
            "=https://home.example/back",
        ] {
            assert!(parse(&[bad]).is_err(), "{bad}");
        }
        assert!(parse(&["okta=https://a.example/x", "okta=https://b.example/x"]).is_err());
    }

    #[test]
    fn refs() {
        let r = auth_ref("https://idp.example", "123");
        assert_eq!(r.len(), 4 + 24);
        assert_ne!(r, auth_ref("https://idp.example1", "23"), "the zero byte separates issuer and subject");
        let both = format!("{r} pk:00");
        assert!(signed_in_with(Some(&both), &r) && signed_in_with(Some(&both), "pk:00"));
        assert!(!signed_in_with(Some(&both), "pk:0"));
        assert!(!signed_in_with(None, &r));
    }
}

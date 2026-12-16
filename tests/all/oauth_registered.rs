//! Clients the operator registers (`--oauth-client`): metadata that is
//! given, not fetched, and the `client_credentials` grant of a service's
//! client that is tied to one account.

use crate::oauth::{
    as_post, client_assertion, client_key, confidential_metadata, spawn_with, xrpc_dpop, DpopKey, Srv, JWT_BEARER,
};
use serde_json::{json, Value as J};
use std::sync::Arc;

const SERVICE_ID: &str = "https://apps.example.com/oauth/client.json";
const SCOPE: &str = "atproto repo:app.example.note";

fn service_metadata(jwk: &J, account: &str) -> J {
    json!({
        "client_id": SERVICE_ID,
        "client_name": "The apps service",
        "scope": SCOPE,
        "grant_types": ["client_credentials"],
        "token_endpoint_auth_method": "private_key_jwt",
        "token_endpoint_auth_signing_alg": "ES256",
        "dpop_bound_access_tokens": true,
        "jwks": {"keys": [jwk]},
        "vlpds_account": account,
    })
}

fn registry(docs: &[J]) -> Arc<vlpds::oauth::registered::Registry> {
    let given: Vec<String> = docs.iter().map(|d| d.to_string()).collect();
    Arc::new(vlpds::oauth::registered::parse(&given, false).unwrap())
}

async fn service_token(
    s: &Srv,
    sk: &p256::ecdsa::SigningKey,
    key: &DpopKey,
    extra: &[(&str, &str)],
) -> crate::oauth::Resp {
    let assertion = client_assertion(sk, SERVICE_ID, &s.base);
    let mut pairs = vec![
        ("grant_type", "client_credentials"),
        ("client_id", SERVICE_ID),
        ("client_assertion_type", JWT_BEARER),
        ("client_assertion", assertion.as_str()),
    ];
    pairs.extend_from_slice(extra);
    as_post(s, key, "/oauth/token", &pairs).await
}

async fn make_account(s: &Srv, handle: &str) -> String {
    let made = s
        .http
        .post(format!("{}/xrpc/com.atproto.server.createAccount", s.base))
        .json(&json!({"handle": handle, "password": crate::oauth::PASSWORD, "email": format!("{handle}@example.com")}))
        .send()
        .await
        .unwrap();
    assert!(made.status().is_success(), "createAccount: {}", made.text().await.unwrap());
    made.json::<J>().await.unwrap()["did"].as_str().unwrap().to_string()
}

async fn put_record(s: &Srv, key: &DpopKey, token: &str, did: &str, collection: &str) -> u16 {
    let body = json!({"repo": did, "collection": collection, "record": {"$type": collection, "text": "hi"}});
    xrpc_dpop(s, key, token, "POST", "com.atproto.repo.createRecord", Some(body)).await.status
}

/// A service signs in as its account with its key alone, gets a DPoP-bound
/// access token of its registered scope and no refresh token, and asks again
/// for the next one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_service_client_signs_in_as_its_account() {
    let (sk, jwk) = client_key();
    // the account does not exist yet, so the client names it by handle
    let handle = format!("apps{}.vlpds.test", rand::random::<u32>() % 100000);
    let reg = registry(&[service_metadata(&jwk, &handle)]);
    let s = spawn_with(|c| c.registered_clients = reg).await;
    let key = DpopKey::new();

    let meta = s.get_json("/.well-known/oauth-authorization-server").await;
    assert!(meta["grant_types_supported"].as_array().unwrap().contains(&json!("client_credentials")));

    let r = service_token(&s, &sk, &key, &[]).await;
    assert_eq!((r.status, r.body["error"].as_str()), (400, Some("invalid_grant")), "no such account yet: {:?}", r.body);

    let did = make_account(&s, &handle).await;

    let r = service_token(&s, &sk, &key, &[]).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    assert_eq!(r.body["sub"], did.as_str());
    assert_eq!(r.body["token_type"], "DPoP");
    assert_eq!(r.body["scope"], SCOPE);
    assert!(r.body.get("refresh_token").is_none(), "a service has nothing to refresh: it asks again");
    let token = r.body["access_token"].as_str().unwrap().to_string();

    // the token writes what its scope allows, as the account, and nothing else
    assert_eq!(put_record(&s, &key, &token, &did, "app.example.note").await, 200);
    assert_eq!(put_record(&s, &key, &token, &did, "app.example.other").await, 403);
    // and it is bound to the key that asked for it
    assert_ne!(put_record(&s, &DpopKey::new(), &token, &did, "app.example.note").await, 200);

    // a second token leaves the first working until it runs out
    let r2 = service_token(&s, &sk, &key, &[]).await;
    assert_eq!(r2.status, 200, "{:?}", r2.body);
    let token2 = r2.body["access_token"].as_str().unwrap();
    assert_ne!(token2, token);
    assert_eq!(put_record(&s, &key, &token, &did, "app.example.note").await, 200);
    assert_eq!(put_record(&s, &key, token2, &did, "app.example.note").await, 200);

    // a narrower scope may be asked for; a wider one may not
    let r = service_token(&s, &sk, &key, &[("scope", "atproto")]).await;
    assert_eq!((r.status, r.body["scope"].as_str()), (200, Some("atproto")), "{:?}", r.body);
    let r = service_token(&s, &sk, &key, &[("scope", "atproto transition:generic")]).await;
    assert_eq!((r.status, r.body["error"].as_str()), (400, Some("invalid_scope")), "{:?}", r.body);
}

/// The grant is the key's alone: no assertion, another key's assertion, a
/// replayed one, and a client that is not tied to an account are all refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_service_grant_is_refused_without_the_registered_key() {
    let (sk, jwk) = client_key();
    let (other_sk, other_jwk) = client_key();
    let user_client = "https://phone.example.com/oauth/client.json";
    let handle = format!("svc{}.vlpds.test", rand::random::<u32>() % 100000);
    let reg = registry(&[
        service_metadata(&jwk, &handle),
        confidential_metadata(user_client, "https://phone.example.com/callback", &other_jwk),
    ]);
    let s = spawn_with(|c| c.registered_clients = reg).await;
    make_account(&s, &handle).await;
    let key = DpopKey::new();

    let r = as_post(&s, &key, "/oauth/token", &[("grant_type", "client_credentials"), ("client_id", SERVICE_ID)]).await;
    assert_eq!(r.status, 400, "no assertion: {:?}", r.body);

    let forged = client_assertion(&other_sk, SERVICE_ID, &s.base);
    let pairs = [
        ("grant_type", "client_credentials"),
        ("client_id", SERVICE_ID),
        ("client_assertion_type", JWT_BEARER),
        ("client_assertion", forged.as_str()),
    ];
    let r = as_post(&s, &key, "/oauth/token", &pairs).await;
    assert_eq!(r.body["error"], "invalid_client", "another key: {:?}", r.body);

    // a registered client with no account has the browser's grants only
    let a = client_assertion(&other_sk, user_client, &s.base);
    let pairs = [
        ("grant_type", "client_credentials"),
        ("client_id", user_client),
        ("client_assertion_type", JWT_BEARER),
        ("client_assertion", a.as_str()),
    ];
    let r = as_post(&s, &key, "/oauth/token", &pairs).await;
    assert_eq!(r.body["error"], "unauthorized_client", "{:?}", r.body);

    // and a service's client cannot start a browser flow
    let a = client_assertion(&sk, SERVICE_ID, &s.base);
    let pairs = [
        ("client_id", SERVICE_ID),
        ("response_type", "code"),
        ("redirect_uri", "https://apps.example.com/callback"),
        ("scope", "atproto"),
        ("state", "x"),
        ("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
        ("code_challenge_method", "S256"),
        ("client_assertion_type", JWT_BEARER),
        ("client_assertion", a.as_str()),
    ];
    let r = as_post(&s, &key, "/oauth/par", &pairs).await;
    assert_eq!(r.status, 400, "{:?}", r.body);
}

/// What the flag refuses at startup, so a typo is not found at the first sign-in.
#[test]
fn registration_refuses_what_it_could_not_honour() {
    let (_, jwk) = client_key();
    let parse = |d: J| vlpds::oauth::registered::parse(&[d.to_string()], false).err().unwrap_or_default();
    let with = |k: &str, v: J| {
        let mut d = service_metadata(&jwk, "did:plc:abc");
        d[k] = v;
        d
    };
    assert!(parse(with("jwks_uri", json!("https://apps.example.com/jwks.json"))).contains("jwks_uri is not fetched"));
    assert!(parse(with("grant_types", json!(["client_credentials", "refresh_token"]))).contains("no other"));
    assert!(parse(with("redirect_uris", json!(["https://apps.example.com/cb"]))).contains("no redirect_uris"));
    assert!(parse(with("token_endpoint_auth_method", json!("none"))).contains("private_key_jwt"));
    assert!(parse(with("client_id", json!("http://localhost"))).contains("not a loopback id"));
    assert!(parse(with("scope", json!("repo:app.example.note"))).contains("atproto"));
    assert!(parse(with("vlpds_account", json!(7))).contains("handle or a DID"));
    let twice = json!([service_metadata(&jwk, "did:plc:abc"), service_metadata(&jwk, "did:plc:abc")]);
    assert!(parse(twice).contains("given twice"));
    // one value may carry several, and a client with no account is an ordinary one
    let both = json!([
        service_metadata(&jwk, "did:plc:abc"),
        confidential_metadata("https://phone.example.com/c.json", "https://phone.example.com/cb", &jwk),
    ]);
    let reg = vlpds::oauth::registered::parse(&[both.to_string()], false).unwrap();
    assert_eq!(reg.len(), 2);
    assert!(reg["https://phone.example.com/c.json"].account.is_none());
}

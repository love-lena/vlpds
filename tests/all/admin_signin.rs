//! Operator sign-in through a sign-in provider (src/admin_signin.rs): the
//! console's start link goes through the provider and comes back with a
//! cookie for an email on the list and for nobody else, the cookie is an
//! operator only from the console's own origin, and the audit log names the
//! email and how it got in. The admin token works as before.

use crate::federated::{add_provider, admin_get, admin_post, location, through_idp, Idp};
use crate::oauth::*;
use serde_json::{json, Value as J};
use std::sync::Arc;

/// The mock provider's user.
const PERSON: &str = "person@example.com";
const START: &str = "/oauth/federated/start?provider=example&operator=1";
const SESSION: &str = "vlpds.admin.getSession";

async fn spawn_for(operators: &[&str]) -> Srv {
    let ops: Vec<String> = operators.iter().map(|o| o.to_string()).collect();
    spawn_with(move |c| {
        c.admin_sign_in = Some(Arc::new(vlpds::admin_signin::Settings::parse("example", &ops).unwrap()))
    })
    .await
}

/// The operator cookie a response sets, as a browser would send it back.
fn operator_cookie(p: &Page) -> Option<String> {
    p.1.get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap())
        .find(|v| v.starts_with("vlpds-operator="))
        .map(|v| v.split(';').next().unwrap().to_string())
}

async fn call(s: &Srv, cookie: Option<&str>, nsid: &str, body: Option<J>, same_origin: bool) -> (u16, J) {
    let url = format!("{}/xrpc/{nsid}", s.base);
    let mut rb = match &body {
        Some(b) => s.http.post(url).json(b),
        None => s.http.get(url),
    };
    if let Some(c) = cookie {
        rb = rb.header("cookie", c);
    }
    if same_origin {
        rb = rb.header("sec-fetch-site", "same-origin");
    }
    let r = rb.send().await.unwrap();
    (r.status().as_u16(), r.json().await.unwrap_or(J::Null))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operator_signs_in_through_the_provider() {
    let s = spawn_for(&["Person@Example.com"]).await;
    let idp = Idp::start().await;
    add_provider(&s, &idp, "example", json!({"trustEmail": true})).await;
    let acct = create_account(&s, "ops").await;
    // the console learns there is a sign-in to offer
    let d = s.get_json("/xrpc/vlpds.server.describeSignInProviders").await;
    assert_eq!(d["operatorSignIn"]["id"], "example", "{d}");

    let page = through_idp(&s, &mut Browser::default(), START).await;
    assert_eq!((page.0, location(&page.1)), (303, "/admin".to_string()), "{}", page.2);
    let set = page.1.get_all("set-cookie").iter().map(|v| v.to_str().unwrap()).find(|v| v.contains("vlpds-operator"));
    let set = set.expect("an operator cookie");
    assert!(set.contains("HttpOnly") && set.contains("SameSite=Strict") && set.contains("Path=/"), "{set}");
    let cookie = operator_cookie(&page).unwrap();

    // the console's first question, and the answer names the list's own spelling
    let (st, j) = call(&s, Some(&cookie), SESSION, None, true).await;
    assert_eq!((st, j), (200, json!({"auth": "provider", "operator": PERSON})));
    assert_eq!(call(&s, None, SESSION, None, true).await.0, 401);
    assert_eq!(call(&s, Some("vlpds-operator=forged.forged"), SESSION, None, true).await.0, 401);

    // a write only from the console's own origin, and the audit log says who and how
    let body = json!({"did": acct.did, "reason": "test", "actor": "someone-else"});
    let (st, j) = call(&s, Some(&cookie), "vlpds.admin.revokeSessions", Some(body.clone()), false).await;
    assert_eq!((st, &j["error"]), (403, &json!("OperatorRefused")), "{j}");
    let (st, j) = call(&s, Some(&cookie), "vlpds.admin.revokeSessions", Some(body), true).await;
    assert_eq!(st, 200, "{j}");
    let (_, log) = admin_get(&s, &format!("vlpds.admin.getAuditLog?did={}", acct.did)).await;
    let entry = log["entries"].as_array().unwrap().iter().find(|e| e["action"] == "sessions.revoke").expect("an entry");
    assert_eq!((&entry["actor"], &entry["auth"]), (&json!(PERSON), &json!("provider")), "{entry}");

    // the token still serves scripts and the CLI, and wins over the cookie
    let (st, j) = admin_get(&s, SESSION).await;
    assert_eq!((st, j), (200, json!({"auth": "token"})));
    // but it opens no console: a browser's request with it is refused, right token or wrong
    for token in ["dev-admin-token", "wrong"] {
        let rb = s.http.get(format!("{}/xrpc/{SESSION}", s.base)).basic_auth("admin", Some(token));
        let r = rb.header("sec-fetch-site", "same-origin").send().await.unwrap();
        let (st, j): (u16, J) = (r.status().as_u16(), r.json().await.unwrap());
        assert_eq!((st, &j["error"]), (403, &json!("TokenNotForConsole")), "{j}");
    }

    // signing out takes the cookie back
    let url = format!("{}/xrpc/vlpds.admin.signOut", s.base);
    let r = s.http.post(url).header("cookie", &cookie).header("sec-fetch-site", "same-origin").send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let cleared = r.headers().get("set-cookie").unwrap().to_str().unwrap().to_string();
    assert!(cleared.starts_with("vlpds-operator=;") && cleared.contains("Max-Age=0"), "{cleared}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_off_the_list_gets_a_cookie() {
    let s = spawn_for(&[PERSON]).await;
    let idp = Idp::start().await;
    add_provider(&s, &idp, "example", json!({"trustEmail": true})).await;
    // an account with the operator's email, signed in on this browser, is no operator
    let mut b = Browser::default();
    let acct = create_account(&s, "person").await;
    crate::federated::device_sign_in(&s, &mut b, &acct).await;
    assert_eq!(call(&s, b.cookie.as_deref(), SESSION, None, true).await.0, 401);

    // someone else at the provider
    idp.state.lock().email = Some("mallory@example.com".into());
    let page = through_idp(&s, &mut b, START).await;
    assert_eq!(page.0, 403, "{}", page.2);
    assert!(page.2.contains("mallory@example.com is not an operator here"), "{}", page.2);
    assert_eq!(operator_cookie(&page), None);

    // an email the provider doesn't vouch for
    idp.state.lock().email = None;
    let page = through_idp(&s, &mut b, START).await;
    assert_eq!((page.0, operator_cookie(&page)), (403, None), "{}", page.2);

    // a provider whose emails the operator hasn't chosen to trust
    idp.state.lock().email = Some(PERSON.into());
    let (st, j) = admin_post(&s, "vlpds.admin.removeSignInProvider", json!({"id": "example"})).await;
    assert_eq!(st, 200, "{j}");
    add_provider(&s, &idp, "example", json!({})).await;
    let page = through_idp(&s, &mut b, START).await;
    assert_eq!((page.0, operator_cookie(&page)), (403, None), "{}", page.2);

    // only the named provider starts a console sign-in
    let other = Idp::start().await;
    add_provider(&s, &other, "other", json!({"trustEmail": true})).await;
    let (st, _, _) = b.get(&s, &format!("{}/oauth/federated/start?provider=other&operator=1", s.base)).await;
    assert_eq!(st, 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_the_setting_there_is_no_console_sign_in() {
    let s = spawn().await;
    let idp = Idp::start().await;
    add_provider(&s, &idp, "example", json!({"trustEmail": true})).await;
    let d = s.get_json("/xrpc/vlpds.server.describeSignInProviders").await;
    assert!(d.get("operatorSignIn").is_none(), "{d}");
    let (st, _, _) = Browser::default().get(&s, &format!("{}{START}", s.base)).await;
    assert_eq!(st, 404);
    // and the token opens the console, as it always has
    let rb = s.http.get(format!("{}/xrpc/{SESSION}", s.base)).basic_auth("admin", Some("dev-admin-token"));
    let r = rb.header("sec-fetch-site", "same-origin").send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    // a cookie this server could have signed means nothing
    let c = format!("vlpds-operator={}", vlpds::admin_signin::mint(&s.app.config.jwt_secret, PERSON, 4_000_000_000));
    assert_eq!(call(&s, Some(&c), SESSION, None, true).await.0, 401);
}

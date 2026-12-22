//! `--append-only-collection`: a log an account's own tools can't rewrite.
use crate::common::*;

const LOG: &str = "com.example.log.entry";
const NOTE: &str = "com.example.note";

async fn spawn() -> TestServer {
    TestServer::spawn_with(|c| c.append_only_collections = vec![LOG.into()]).await
}

async fn scoped(s: &TestServer, a: &TestAccount, name: &str, scopes: &str) -> Auth {
    let body = json!({"name": name, "scopes": scopes});
    let j = s.xrpc.post("com.atproto.server.createAppPassword", &body, &a.auth()).await.ok();
    let j = s.create_session(&a.handle, j["password"].as_str().unwrap()).await.ok();
    Auth::Bearer(j["accessJwt"].as_str().unwrap().into())
}

fn entry(text: &str) -> J {
    json!({"$type": LOG, "text": text})
}

async fn create(s: &TestServer, a: &TestAccount, auth: &Auth, coll: &str, rkey: &str) -> Resp {
    let body = json!({"repo": a.did, "collection": coll, "rkey": rkey, "record": {"$type": coll, "text": "a"}, "validate": false});
    s.xrpc.post("com.atproto.repo.createRecord", &body, auth).await
}

async fn put(s: &TestServer, a: &TestAccount, auth: &Auth, rkey: &str) -> Resp {
    let body = json!({"repo": a.did, "collection": LOG, "rkey": rkey, "record": entry("changed"), "validate": false});
    s.xrpc.post("com.atproto.repo.putRecord", &body, auth).await
}

async fn delete(s: &TestServer, a: &TestAccount, auth: &Auth, rkey: &str) -> Resp {
    let body = json!({"repo": a.did, "collection": LOG, "rkey": rkey});
    s.xrpc.post("com.atproto.repo.deleteRecord", &body, auth).await
}

/// `write` after a harmless one, which must not land either.
async fn batch(s: &TestServer, a: &TestAccount, auth: &Auth, write: J) -> Resp {
    let note = json!({"$type": "com.atproto.repo.applyWrites#create", "collection": NOTE, "rkey": "smuggle",
        "value": {"$type": NOTE, "text": "a"}});
    let body = json!({"repo": a.did, "writes": [note, write], "validate": false});
    s.xrpc.post("com.atproto.repo.applyWrites", &body, auth).await
}

fn batched(action: &str, rkey: &str) -> J {
    let mut w = json!({"$type": format!("com.atproto.repo.applyWrites#{action}"), "collection": LOG, "rkey": rkey});
    if action != "delete" {
        w["value"] = entry("changed");
    }
    w
}

async fn keys(s: &TestServer, a: &TestAccount, coll: &str) -> Vec<(String, J)> {
    let q = [("repo", a.did.as_str()), ("collection", coll), ("reverse", "true")];
    let j = s.xrpc.get("com.atproto.repo.listRecords", &q, &Auth::None).await.ok();
    let rows = j["records"].as_array().unwrap().iter();
    rows.map(|r| (r["uri"].as_str().unwrap().rsplit('/').next().unwrap().into(), r["value"]["text"].clone())).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_key_that_names_the_log_adds_to_it_and_none_rewrites_it() {
    let s = spawn().await;
    let a = s.create_account("logger").await;
    let log = scoped(&s, &a, "log", &format!("repo:{LOG}?action=create")).await;
    create(&s, &a, &log, LOG, "0001").await.ok();
    create(&s, &a, &log, LOG, "0002").await.ok();
    // an entry's key is taken for good
    create(&s, &a, &log, LOG, "0002").await.client_err();

    let j = s.xrpc.post("com.atproto.server.createAppPassword", &json!({"name": "plain"}), &a.auth()).await.ok();
    let j = s.create_session(&a.handle, j["password"].as_str().unwrap()).await.ok();
    let plain = Auth::Bearer(j["accessJwt"].as_str().unwrap().into());
    // every action on the log by name: its changes are refused all the same
    let named = scoped(&s, &a, "named", &format!("repo:{LOG}")).await;
    let wild = scoped(&s, &a, "wild", "repo:* blob:*/*").await;
    for (who, auth) in [("full session", &a.auth()), ("app password", &plain), ("repo:*", &wild), ("log", &log)] {
        if who != "log" {
            assert_eq!(create(&s, &a, auth, LOG, "0009").await.status, 403, "{who}: create");
            assert_eq!(batch(&s, &a, auth, batched("create", "0009")).await.status, 403, "{who}: batched create");
        }
        assert_eq!(put(&s, &a, auth, "0001").await.status, 403, "{who}: put");
        assert_eq!(delete(&s, &a, auth, "0001").await.status, 403, "{who}: delete");
        for action in ["update", "delete"] {
            assert_eq!(batch(&s, &a, auth, batched(action, "0001")).await.status, 403, "{who}: batched {action}");
        }
    }
    put(&s, &a, &named, "0001").await.err(403, "AppendOnlyCollection");
    put(&s, &a, &named, "0009").await.err(403, "AppendOnlyCollection");
    delete(&s, &a, &named, "0001").await.err(403, "AppendOnlyCollection");

    // an import replaces the whole repo
    let car = s.get_repo_car(&a.did).await;
    s.import_repo(&a.auth(), car).await.err(403, "AppendOnlyCollection");

    let kept = vec![("0001".to_string(), json!("a")), ("0002".to_string(), json!("a"))];
    assert_eq!(keys(&s, &a, LOG).await, kept);
    assert_eq!(keys(&s, &a, NOTE).await, vec![], "a refused batch applies nothing");

    // the rest of the repo is as it was
    create(&s, &a, &wild, NOTE, "n").await.ok();
    create(&s, &a, &log, NOTE, "m").await.err_status(403);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repo_without_a_log_still_takes_an_import() {
    let s = spawn().await;
    let a = s.create_account("mover").await;
    create(&s, &a, &a.auth(), NOTE, "n").await.ok();
    let car = s.get_repo_car(&a.did).await;
    s.import_repo(&a.auth(), car).await.ok();
    assert_eq!(keys(&s, &a, NOTE).await.len(), 1);
}

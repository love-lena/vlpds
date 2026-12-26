//! `swapRecord` on space writes (`--spaces`): a write made from an older
//! version of a record is refused with `InvalidSwap`, and of writers racing
//! from the same version one gets in.

use crate::common::spaces::SpaceClient;
use crate::common::*;

const TYPE: &str = "com.example.group";
const COLL: &str = "com.example.post";
const OWNER: &str =
    "space:com.example.group?collection=com.example.post&action=read&action=create&action=update&action=delete&manage=create";

fn rec(text: &str) -> J {
    json!({"$type": COLL, "text": text, "createdAt": "2026-10-01T00:00:00.000Z"})
}

async fn put(c: &SpaceClient, space: &str, rkey: &str, text: &str, swap: Option<J>) -> Resp {
    let mut b = json!({"space": space, "repo": c.did, "collection": COLL, "rkey": rkey, "record": rec(text)});
    if let Some(s) = swap {
        b["swapRecord"] = s;
    }
    c.post("com.atproto.space.putRecord", b).await
}

async fn text_of(c: &SpaceClient, space: &str, rkey: &str) -> J {
    let q = [("space", space), ("repo", c.did.as_str()), ("collection", COLL), ("rkey", rkey)];
    c.get("com.atproto.space.getRecord", &q).await.ok()["value"]["text"].clone()
}

fn cid(r: Resp) -> J {
    r.ok()["cid"].clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_from_an_older_version_is_refused() {
    let s = TestServer::spawn_with(|c| c.spaces = true).await;
    let c = SpaceClient::new(&s, "ssw1", OWNER).await;
    let space = c.create_space(TYPE, "swap").await;
    let refused = |r: Resp| assert_eq!((r.status, r.error_name()), (400, Some("InvalidSwap")), "{r:?}");

    let v1 = cid(put(&c, &space, "a", "one", Some(J::Null)).await);
    refused(put(&c, &space, "a", "again", Some(J::Null)).await);
    let v2 = cid(put(&c, &space, "a", "two", Some(v1.clone())).await);
    refused(put(&c, &space, "a", "late", Some(v1.clone())).await);
    // the write that got in, sent again because its answer was lost
    assert_eq!(cid(put(&c, &space, "a", "two", Some(v1.clone())).await), v2);
    assert_eq!(put(&c, &space, "a", "x", Some(json!("not a cid"))).await.error_name(), Some("InvalidRequest"));

    let op = |kind: &str, rkey: &str, swap: &J| {
        let mut w = json!({"$type": format!("com.atproto.space.applyWrites#{kind}"), "collection": COLL, "rkey": rkey});
        if kind != "delete" {
            w["value"] = rec("batch");
        }
        if !swap.is_null() {
            w["swapRecord"] = swap.clone();
        }
        w
    };
    // one stale write refuses its whole batch
    refused(c.apply_writes(&space, json!([op("create", "b", &J::Null), op("update", "a", &v1)])).await);
    let q = [("space", space.as_str()), ("repo", c.did.as_str()), ("collection", COLL), ("rkey", "b")];
    assert_eq!(c.get("com.atproto.space.getRecord", &q).await.status, 400, "`b` never went in");
    assert_eq!(text_of(&c, &space, "a").await, json!("two"));
    let r = c.apply_writes(&space, json!([op("create", "b", &J::Null), op("update", "a", &v2)])).await.ok();
    let v3 = r["results"][1]["cid"].clone();

    let del = |swap: &J| json!({"space": space, "repo": c.did, "collection": COLL, "rkey": "a", "swapRecord": swap});
    refused(c.post("com.atproto.space.deleteRecord", del(&v2)).await);
    refused(c.apply_writes(&space, json!([op("delete", "a", &v2)])).await);
    c.post("com.atproto.space.deleteRecord", del(&v3)).await.ok();
    c.post("com.atproto.space.deleteRecord", del(&v3)).await.ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_of_the_writers_racing_from_a_version_gets_in() {
    let s = TestServer::spawn_with(|c| c.spaces = true).await;
    let c = SpaceClient::new(&s, "ssw2", OWNER).await;
    let space = c.create_space(TYPE, "race").await;
    let mut at = cid(put(&c, &space, "a", "start", None).await);
    for round in 0..5 {
        let texts: Vec<String> = (0..8).map(|i| format!("{round}-{i}")).collect();
        let rs = futures::future::join_all(texts.iter().map(|t| put(&c, &space, "a", t, Some(at.clone())))).await;
        let won: Vec<usize> = (0..rs.len()).filter(|&i| rs[i].status == 200).collect();
        assert_eq!(won.len(), 1, "round {round}: {rs:?}");
        assert!(rs.iter().all(|r| r.status == 200 || r.error_name() == Some("InvalidSwap")), "{rs:?}");
        assert_eq!(text_of(&c, &space, "a").await, json!(texts[won[0]]));
        at = rs[won[0]].json["cid"].clone();
    }
}

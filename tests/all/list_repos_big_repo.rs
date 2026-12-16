//! listRepos beside one very large repo: a page costs the same whatever the
//! repos it passes hold. The big repo's rows are written straight into the
//! shard DB (as list_repos_scale does), then compacted into sorted runs of
//! many SSTs, on a store with S3-like latency.

use crate::common::*;
use std::sync::Arc;
use std::time::{Duration, Instant};
use vlpds::state;

async fn write_repo(db: &slatedb::Db, did: &str, i: u64) {
    let mut wb = slatedb::WriteBatch::new();
    let head = state::Head {
        commit: Cid::dag_cbor(b"commit"),
        data: Cid::dag_cbor(b"data"),
        rev: vlatproto::tid::Tid(1_000_000 + i),
        commit_block: bytes::Bytes::new(),
    };
    wb.put(state::head_key(did), head.encode());
    let acct = state::Account { did: did.to_string(), handle: state::bulk_handle(i), ..Default::default() };
    wb.put(state::account_key(did), serde_json::to_vec(&acct).unwrap());
    db.write(wb).await.unwrap();
}

/// `n` records' rows for `did`: the record, its CID index row, and an MST
/// node for every eighth.
async fn write_records(db: &slatedb::Db, did: &str, n: u64, value_len: usize) {
    let mut i = 0;
    while i < n {
        let mut wb = slatedb::WriteBatch::new();
        for _ in 0..2000.min(n - i) {
            let path = format!("org.example.signal/{i:013}");
            let cid = Cid::dag_cbor(&i.to_be_bytes());
            wb.put(state::record_key(did, 1, &path), random_bytes(value_len));
            wb.put(state::record_cid_key(did, 1, &cid, &path), b"");
            if i % 8 == 0 {
                wb.put(state::mst_node_key(did, 1, &cid), random_bytes(1024));
            }
            i += 1;
        }
        db.write(wb).await.unwrap();
    }
}

async fn settle(db: &slatedb::Db) {
    db.flush().await.unwrap();
    let t = Instant::now();
    loop {
        let m = db.manifest();
        if m.l0().len() < 4 && !m.compacted().is_empty() {
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(1800), "compaction did not settle");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Every repo is listed once, in small pages and in one, when a repo whose
/// rows fill several tables of each sorted run sits among them, and the
/// page does not pay a store read per table of that repo.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_passes_a_big_repo() {
    let s = TestServer::spawn_lone(|c| c.memory_store = Some(Arc::new(throttled_store(25)))).await;
    let repos = 40u64;
    let shard_of = |did: &str| s.app.partitions.layout().shard_of_slot(vlsync_store::slots::slot_of(did));
    let mut want = std::collections::BTreeSet::new();
    for i in 0..=repos {
        let did = state::bulk_did(i);
        write_repo(&s.app.partitions.get(shard_of(&did)).unwrap().db, &did, i).await;
        want.insert(did);
    }
    let big = state::bulk_did(repos);
    let p = s.app.partitions.get(shard_of(&big)).unwrap();
    write_records(&p.db, &big, 300_000, 400).await;
    settle(&p.db).await;
    let tables: usize = p.db.manifest().compacted().iter().map(|r| r.sst_views().len()).sum();
    assert!(tables >= 6, "the big repo should span several tables, not {tables}");
    let mut got = std::collections::BTreeSet::new();
    let mut cursor: Option<String> = None;
    loop {
        let mut q = vec![("limit", "7")];
        if let Some(c) = &cursor {
            q.push(("cursor", c));
        }
        let r = s.xrpc.get("com.atproto.sync.listRepos", &q, &Auth::None).await.ok();
        for repo in r["repos"].as_array().unwrap() {
            assert!(got.insert(repo["did"].as_str().unwrap().to_string()), "{} listed twice", repo["did"]);
        }
        match r["cursor"].as_str() {
            Some(c) => cursor = Some(c.to_string()),
            None => break,
        }
    }
    assert_eq!(got, want);
    // a seek past the big repo's tables took 25 ms a table, twice a page
    let mut best = Duration::MAX;
    for _ in 0..3 {
        let (n, el) = timed_page(&s, "1000").await;
        assert_eq!(n, want.len());
        best = best.min(el);
    }
    assert!(best < Duration::from_millis(200), "a page took {best:.1?} beside {tables} tables");
}

async fn timed_page(s: &TestServer, limit: &str) -> (usize, Duration) {
    let t = Instant::now();
    let r = s.xrpc.get("com.atproto.sync.listRepos", &[("limit", limit)], &Auth::None).await.ok();
    (r["repos"].as_array().unwrap().len(), t.elapsed())
}

/// Page time with and without a big repo (ignored; run with --ignored
/// --nocapture). VLPDS_BIG_N records (default 2M) of VLPDS_BIG_LEN bytes,
/// VLPDS_BIG_MS store latency.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn big_repo_bench() {
    let n: u64 = env_or("VLPDS_BIG_N", 2_000_000);
    let len: usize = env_or("VLPDS_BIG_LEN", 400);
    let ms: u64 = env_or("VLPDS_BIG_MS", 10);
    let s = TestServer::spawn_lone(|c| c.memory_store = Some(Arc::new(throttled_store(ms)))).await;
    let repos = 300u64;
    let shard_of = |did: &str| s.app.partitions.layout().shard_of_slot(vlsync_store::slots::slot_of(did));
    for i in 0..repos {
        let did = state::bulk_did(i);
        write_repo(&s.app.partitions.get(shard_of(&did)).unwrap().db, &did, i).await;
    }
    for p in s.app.partitions.owned() {
        p.db.flush().await.unwrap();
    }
    for _ in 0..3 {
        let (got, el) = timed_page(&s, "1000").await;
        eprintln!("before: {got} repos in {el:.1?}");
    }
    let big = state::bulk_did(repos);
    let p = s.app.partitions.get(shard_of(&big)).unwrap();
    write_repo(&p.db, &big, repos).await;
    let t = Instant::now();
    write_records(&p.db, &big, n, len).await;
    eprintln!("wrote {n} records in {:.1?}", t.elapsed());
    settle(&p.db).await;
    let m = p.db.manifest();
    eprintln!(
        "settled in {:.1?}: L0 {}, runs {:?}",
        t.elapsed(),
        m.l0().len(),
        m.compacted().iter().map(|r| r.sst_views().len()).collect::<Vec<_>>()
    );
    for limit in ["1000", "1000", "1000", "1", "1"] {
        let (got, el) = timed_page(&s, limit).await;
        eprintln!("after, limit {limit}: {got} repos in {el:.1?}");
    }
}

//! One account's uploadBlobs store their bytes at the same time: the
//! account's quota lock covers the quota check and the count, not the copy
//! of a large blob to its final key, which takes S3 seconds
//! (`blob_quota::commit`).

use crate::common::*;
use object_store::path::Path;
use object_store::{
    GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta, ObjectStore, PutMultipartOptions, PutOptions,
    PutPayload, PutResult,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// A large blob: past the 8 MiB a single PUT holds, so it is copied.
const LARGE: usize = 9 << 20;

/// A store whose copy to a blob's final key waits until `together` of them
/// are in flight (or `PATIENCE` runs out), and records how many were.
#[derive(Debug)]
struct SlowCopies {
    inner: object_store::memory::InMemory,
    together: usize,
    copying: AtomicUsize,
    peak: AtomicUsize,
}

const PATIENCE: Duration = Duration::from_secs(5);

impl SlowCopies {
    fn new(together: usize) -> Arc<Self> {
        Arc::new(SlowCopies {
            inner: Default::default(),
            together,
            copying: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
        })
    }
}

impl std::fmt::Display for SlowCopies {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SlowCopies")
    }
}

#[async_trait::async_trait]
impl ObjectStore for SlowCopies {
    async fn put_opts(
        &self,
        location: &Path,
        payload: PutPayload,
        opts: PutOptions,
    ) -> object_store::Result<PutResult> {
        self.inner.put_opts(location, payload, opts).await
    }
    async fn put_multipart_opts(
        &self,
        location: &Path,
        opts: PutMultipartOptions,
    ) -> object_store::Result<Box<dyn MultipartUpload>> {
        self.inner.put_multipart_opts(location, opts).await
    }
    async fn get_opts(&self, location: &Path, options: GetOptions) -> object_store::Result<GetResult> {
        self.inner.get_opts(location, options).await
    }
    fn delete_stream(
        &self,
        l: futures::stream::BoxStream<'static, object_store::Result<Path>>,
    ) -> futures::stream::BoxStream<'static, object_store::Result<Path>> {
        self.inner.delete_stream(l)
    }
    fn list(&self, prefix: Option<&Path>) -> futures::stream::BoxStream<'static, object_store::Result<ObjectMeta>> {
        self.inner.list(prefix)
    }
    fn list_with_offset(
        &self,
        prefix: Option<&Path>,
        offset: &Path,
    ) -> futures::stream::BoxStream<'static, object_store::Result<ObjectMeta>> {
        self.inner.list_with_offset(prefix, offset)
    }
    async fn list_with_delimiter(&self, prefix: Option<&Path>) -> object_store::Result<ListResult> {
        self.inner.list_with_delimiter(prefix).await
    }
    async fn copy_opts(&self, from: &Path, to: &Path, options: object_store::CopyOptions) -> object_store::Result<()> {
        if to.as_ref().contains("/blob/") {
            let n = self.copying.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(n, Ordering::SeqCst);
            let waited = tokio::time::Instant::now();
            while self.peak.load(Ordering::SeqCst) < self.together && waited.elapsed() < PATIENCE {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            self.copying.fetch_sub(1, Ordering::SeqCst);
        }
        self.inner.copy_opts(from, to, options).await
    }
}

fn large(seed: u8) -> Vec<u8> {
    (0..LARGE).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

async fn quota(s: &TestServer, did: &str) -> J {
    s.xrpc.get("vlpds.admin.getSubject", &[("did", did)], &Auth::Admin).await.ok()["quota"].clone()
}

async fn upload_at_once(s: &TestServer, a: &TestAccount, n: u8) -> Vec<Resp> {
    let ups = (0..n).map(|seed| {
        let (x, auth) = (s.xrpc.clone(), a.auth());
        async move { x.post_bytes("com.atproto.repo.uploadBlob", large(seed), "application/octet-stream", &auth).await }
    });
    futures::future::join_all(ups).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_accounts_large_uploads_are_stored_at_the_same_time() {
    let store = SlowCopies::new(3);
    let held = store.clone();
    let s = TestServer::spawn_with(move |c| {
        c.memory_store = Some(held);
        c.max_blob_size = 20 << 20;
    })
    .await;
    let a = s.create_account("together").await;

    let replies = upload_at_once(&s, &a, 3).await;
    for r in &replies {
        assert_eq!(r.ok()["blob"]["size"], LARGE);
    }
    assert_eq!(store.peak.load(Ordering::SeqCst), 3, "copies to the final key in flight at once");
    let q = quota(&s, &a.did).await;
    assert_eq!(q["bytes"].as_u64(), Some(3 * LARGE as u64));
    assert_eq!(q["uploadsToday"], 3);
}

/// Uploads running at once are checked against what the others were let
/// through with: together they stay inside a quota each alone would fit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uploads_at_once_cannot_pass_the_quota_together() {
    let store = SlowCopies::new(2);
    let held = store.clone();
    let s = TestServer::spawn_with(move |c| {
        c.memory_store = Some(held);
        c.max_blob_size = 20 << 20;
    })
    .await;
    let a = s.create_account("squeeze").await;
    let room = 2 * LARGE as u64 + 1;
    s.xrpc.post("vlpds.admin.setBlobQuota", &json!({"did": a.did, "bytes": room}), &Auth::Admin).await.ok();

    let replies = upload_at_once(&s, &a, 3).await;
    let stored = replies.iter().filter(|r| r.is_ok()).count();
    assert_eq!(stored, 2, "{:?}", replies.iter().map(|r| r.text()).collect::<Vec<_>>());
    replies.iter().find(|r| !r.is_ok()).unwrap().err(413, "BlobQuotaExceeded");
    let q = quota(&s, &a.did).await;
    assert_eq!(q["bytes"].as_u64(), Some(2 * LARGE as u64));
    assert_eq!(q["uploadsToday"], 2);

    // the refused upload's share was given back: with room again, it fits
    s.xrpc.post("vlpds.admin.setBlobQuota", &json!({"did": a.did, "bytes": 4 * LARGE}), &Auth::Admin).await.ok();
    let again = upload_at_once(&s, &a, 3).await;
    assert!(again.iter().all(|r| r.is_ok()));
    assert_eq!(quota(&s, &a.did).await["bytes"].as_u64(), Some(3 * LARGE as u64));
}

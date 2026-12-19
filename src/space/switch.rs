//! Whether a node started with `--spaces` serves them now
//! (docs/spaces/operating.md "Turning serving off without a restart").
//!
//! `--spaces` decides what a node is built with: the KEM keys, the workers'
//! space state, the outbox. This switch decides only whether the member
//! methods (`com.atproto.space.*`, `com.atproto.memberspace.*`) answer. Off,
//! they answer 501 as on a node without the flag; nothing is deleted, and
//! the operator's own reads of space metadata go on working.
//!
//! The state is the object `{prefix}/config/spaces.json`. Absent: serving.
//! A node reads it before it takes a request and again every
//! [`REFRESH_EVERY`], so a cluster's other nodes follow a change within that
//! time. A node that cannot read the object at its start does not serve
//! spaces until it can: off is the side to fail on.
//!
//! ```json
//! { "serving": false, "updatedAt": "...", "updatedBy": "admin", "note": "..." }
//! ```

use object_store::{ObjectStoreExt, PutMode, PutOptions, PutPayload};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use vlsync_store::store::Store;

pub const REFRESH_EVERY: Duration = Duration::from_secs(60);
const CALL_DEADLINE: Duration = Duration::from_secs(5);
pub const MAX_NOTE: usize = 280;

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Doc {
    #[serde(default = "yes")]
    pub serving: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

pub fn config_path(store: &Store) -> object_store::path::Path {
    object_store::path::Path::from(format!("{}/config/spaces.json", store.prefix))
}

pub struct Switch {
    serving: AtomicBool,
    /// The stored object as last read or written. None: never written.
    doc: parking_lot::Mutex<Option<Doc>>,
    /// Why the last read failed, until one succeeds.
    error: parking_lot::Mutex<Option<String>>,
    started: AtomicBool,
}

impl Default for Switch {
    fn default() -> Switch {
        Switch::new()
    }
}

impl Switch {
    /// Serving, as with no stored object.
    pub fn new() -> Switch {
        Switch {
            serving: AtomicBool::new(true),
            doc: Default::default(),
            error: Default::default(),
            started: AtomicBool::new(false),
        }
    }

    pub fn serving(&self) -> bool {
        self.serving.load(Ordering::Acquire)
    }

    pub fn doc(&self) -> Option<Doc> {
        self.doc.lock().clone()
    }

    pub fn error(&self) -> Option<String> {
        self.error.lock().clone()
    }

    fn install(&self, doc: Option<Doc>) {
        let serving = doc.as_ref().is_none_or(|d| d.serving);
        if self.serving.swap(serving, Ordering::AcqRel) != serving {
            tracing::info!(serving, "Spaces serving switch changed");
        }
        *self.doc.lock() = doc;
        *self.error.lock() = None;
    }

    /// Reads the object and follows it. On an error the node keeps what it
    /// had, except at its start (`first`), where it stops serving.
    pub async fn refresh(&self, store: &Store, first: bool) -> anyhow::Result<()> {
        let read = async {
            let got = tokio::time::timeout(CALL_DEADLINE, async {
                match store.raw.get(&config_path(store)).await {
                    Ok(r) => Ok::<_, object_store::Error>(Some(r.bytes().await?)),
                    Err(object_store::Error::NotFound { .. }) => Ok(None),
                    Err(e) => Err(e),
                }
            })
            .await
            .map_err(|_| anyhow::anyhow!("reading the spaces switch timed out"))??;
            anyhow::Ok(match got {
                None => None,
                Some(b) => Some(serde_json::from_slice::<Doc>(&b)?),
            })
        };
        match read.await {
            Ok(doc) => {
                self.install(doc);
                Ok(())
            }
            Err(e) => {
                *self.error.lock() = Some(format!("{e:#}"));
                if first {
                    self.serving.store(false, Ordering::Release);
                }
                Err(e)
            }
        }
    }

    /// Stores the switch and follows it on this node.
    pub async fn set(&self, store: &Store, serving: bool, by: &str, note: Option<String>) -> anyhow::Result<Doc> {
        let doc = Doc {
            serving,
            updated_at: Some(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
            updated_by: Some(by.to_string()),
            note: note.map(|n| n.trim().to_string()).filter(|n| !n.is_empty()),
        };
        let body = serde_json::to_vec_pretty(&doc)?;
        // The last write wins: the object is one flag, and both writers meant theirs.
        tokio::time::timeout(
            CALL_DEADLINE,
            store.raw.put_opts(
                &config_path(store),
                PutPayload::from(body),
                PutOptions { mode: PutMode::Overwrite, ..Default::default() },
            ),
        )
        .await
        .map_err(|_| anyhow::anyhow!("writing the spaces switch timed out"))??;
        self.install(Some(doc.clone()));
        Ok(doc)
    }
}

/// This node's refresher (once): every [`REFRESH_EVERY`], until the switch
/// is dropped. The first read is the caller's, before it serves.
pub fn spawn_refresher(sw: &Arc<Switch>, store: Store) {
    if sw.started.swap(true, Ordering::AcqRel) {
        return;
    }
    let weak = Arc::downgrade(sw);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(REFRESH_EVERY).await;
            let Some(s) = weak.upgrade() else { return };
            if let Err(e) = s.refresh(&store, false).await {
                tracing::warn!("Spaces serving switch refresh failed (keeping the last state): {e:#}");
            }
        }
    });
}

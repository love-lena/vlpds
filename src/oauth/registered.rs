//! OAuth clients the operator registers at startup (`--oauth-client`).
//!
//! A client is otherwise known by a metadata document fetched from its
//! `client_id` URL, over https from a public address. A server that only a
//! private network reaches has clients no such fetch can find, so the
//! operator hands their metadata to the node itself: a registered client's
//! document is the one given here, and nothing is fetched for it, `jwks_uri`
//! included.
//!
//! A registered client may also be tied to one account (`vlpds_account`): a
//! service with no person to sign in. It gets the `client_credentials` grant
//! and no other, so the only way to its tokens is its own key.

use super::client::{self, Client};
use serde_json::Value as J;
use std::collections::HashMap;
use std::sync::Arc;

/// The grant a client tied to an account uses.
pub const SERVICE_GRANT: &str = "client_credentials";
pub const MAX_CLIENTS: usize = 64;

#[derive(Clone)]
pub struct Registered {
    pub client: Arc<Client>,
    /// The handle or DID a service client's tokens are for.
    pub account: Option<String>,
}

/// By `client_id`.
pub type Registry = HashMap<String, Registered>;

/// Each value is one metadata document or a JSON array of them, so the one
/// environment variable can carry several.
pub fn parse(values: &[String], dev_mode: bool) -> Result<Registry, String> {
    let mut out = Registry::new();
    for v in values.iter().map(|v| v.trim()).filter(|v| !v.is_empty()) {
        let doc: J = serde_json::from_str(v).map_err(|e| format!("--oauth-client is not JSON: {e}"))?;
        let docs = match doc {
            J::Array(a) => a,
            d => vec![d],
        };
        for md in docs {
            let id = md.get("client_id").and_then(|i| i.as_str()).unwrap_or("").to_string();
            let (c, account) =
                client::registered(md, dev_mode).map_err(|e| format!("--oauth-client \"{id}\": {}", e.description))?;
            if out.insert(c.id.clone(), Registered { client: Arc::new(c), account }).is_some() {
                return Err(format!("--oauth-client \"{id}\" is given twice"));
            }
        }
    }
    if out.len() > MAX_CLIENTS {
        return Err(format!("--oauth-client: at most {MAX_CLIENTS} clients"));
    }
    Ok(out)
}

/// Whether any registered client is a service's.
pub fn has_service(r: &Registry) -> bool {
    r.values().any(|c| c.account.is_some())
}

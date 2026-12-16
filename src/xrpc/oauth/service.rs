//! The `client_credentials` grant: a registered client that is tied to one
//! account (`crate::oauth::registered`) signs in as that account with its
//! own key. There is no person, no code and no refresh token: the client
//! asks again when its access token runs out.

use super::*;

/// The account a service's client is tied to, for `route_key`.
pub(super) async fn routing(app: &App, client_id: &str) -> Option<String> {
    let account = app.config.registered_clients.get(client_id)?.account.clone()?;
    resolve_identifier(app, &account).await
}

pub(super) async fn grant(
    app: &Arc<App>,
    client: &Client,
    client_auth: ClientAuth,
    p: &HashMap<String, String>,
    proof: &DpopProof,
    ip: Option<String>,
) -> Result<J, OAuthError> {
    // Only what the operator registered, whatever a fetched document says.
    let account = app
        .config
        .registered_clients
        .get(&client.id)
        .and_then(|r| r.account.clone())
        .ok_or_else(|| OAuthError::unauthorized_client("This client is not tied to an account"))?;
    if !matches!(client_auth, ClientAuth::PrivateKeyJwt { .. }) {
        return Err(OAuthError::invalid_client("This grant needs client authentication"));
    }
    let did = resolve_identifier(app, &account)
        .await
        .filter(|d| d.starts_with("did:"))
        .ok_or_else(|| OAuthError::invalid_grant("The client's account does not exist"))?;
    require_owner(app, &did)?;
    // the registered scope, or a narrower one asked for
    let scope = match p.get("scope").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        None => client.scopes.join(" "),
        Some(asked) => {
            if let Some(s) = asked.split(' ').find(|s| !client.scopes.iter().any(|c| c == s)) {
                return Err(OAuthError::invalid_scope(&format!("Scope \"{s}\" is not registered for this client")));
            }
            if !asked.split(' ').any(|s| s == "atproto") {
                return Err(OAuthError::invalid_scope("Missing \"atproto\" scope"));
            }
            asked.to_string()
        }
    };
    ensure_active_any(app, &did).await.map_err(|e| OAuthError::invalid_grant(&e.message))?;
    let token_scope = lexicon::build_token_scope_cached(app, &scope, &did, None)
        .await
        .map_err(|e| OAuthError::invalid_request(&e.to_string()))?;
    let now = now_secs();
    // Each grant is a session of its own, good for one access token. The
    // ones whose token ran out go here, so they never pile up.
    for old in store::list_sessions(app, &did).await? {
        if old.client_id == client.id && old.expires_at < now {
            store::delete_session(app, &did, &old.id).await?;
        }
    }
    let epoch = crate::xrpc::auth_epoch(app, &did).await.map_err(|e| OAuthError::server_error(&e.message))?;
    let mut s = Session {
        id: ou::random_id("ses-", 16),
        did: did.clone(),
        client_id: client.id.clone(),
        client_auth,
        dpop_jkt: proof.jkt.clone(),
        scope,
        token_scope,
        created_at: now,
        updated_at: now,
        expires_at: 0,
        token_id: String::new(),
        refresh_gen: 0,
        refresh_salt: ou::random_id("", 16),
        device_id: None,
        request_id: None,
        auth_cred: None,
        space_collections: None,
        created_ip: ip.clone(),
        ip,
    };
    issue_tokens(app, client, &mut s, store::SessionGuard::New { auth_epoch: epoch }).await
}

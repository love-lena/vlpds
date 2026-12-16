//! A sign-in ticket (`--sign-in-tickets`): the operator mints one for an
//! account (`vlpds.admin.createSignInTicket`) and a machine exchanges it,
//! once and within minutes, for an OAuth session of that account, where the
//! account has no sign-in provider to vouch for it (a test's accounts).
//!
//! `tkt-{b64u(did)}.{id}.{exp}.{mac}`: the account routes the exchange to
//! its owner, where the id is claimed so the ticket works once.

use super::util::{b64u, b64u_decode, hmac_sha256, now_secs, random_id};

/// `subject_token_type` of a ticket at the token-exchange grant.
pub const TOKEN_TYPE: &str = "urn:vlpds:params:oauth:token-type:sign-in-ticket";
/// No longer than a replay claim is kept (`util::MAX_CLAIM_TTL`), or a
/// spent ticket would work again.
pub const TTL: i64 = 300;

pub struct Ticket {
    pub did: String,
    pub id: String,
    pub exp: i64,
}

fn mac(key: &[u8; 32], did: &str, id: &str, exp: i64) -> [u8; 32] {
    hmac_sha256(key, &[did.as_bytes(), id.as_bytes(), &exp.to_be_bytes()])
}

/// The ticket and when it stops working (unix seconds).
pub fn mint(key: &[u8; 32], did: &str) -> (String, i64) {
    let (id, exp) = (random_id("", 16), now_secs() + TTL);
    (format!("tkt-{}.{id}.{exp}.{}", b64u(did.as_bytes()), b64u(mac(key, did, &id, exp))), exp)
}

fn fields(t: &str) -> Option<(Ticket, Vec<u8>)> {
    let mut it = t.strip_prefix("tkt-")?.split('.');
    let did = String::from_utf8(b64u_decode(it.next()?)?).ok()?;
    let id = it.next()?.to_string();
    let exp = it.next()?.parse().ok()?;
    let mac = b64u_decode(it.next()?)?;
    if it.next().is_some() || !did.starts_with("did:") || id.is_empty() {
        return None;
    }
    Some((Ticket { did, id, exp }, mac))
}

/// The account an (unverified) ticket names, for routing.
pub fn routing(t: &str) -> Option<String> {
    fields(t).map(|(t, _)| t.did)
}

/// None: not one this server minted, or past its time.
pub fn verify(key: &[u8; 32], t: &str) -> Option<Ticket> {
    let (t, given) = fields(t)?;
    let live = t.exp > now_secs() && t.exp <= now_secs() + TTL;
    (crate::auth::ct_eq(&mac(key, &t.did, &t.id, t.exp), &given) && live).then_some(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ticket_is_its_makers_and_for_a_while() {
        let (key, other) = ([7u8; 32], [8u8; 32]);
        let (t, exp) = mint(&key, "did:plc:abc");
        let v = verify(&key, &t).unwrap();
        assert_eq!((v.did.as_str(), v.exp), ("did:plc:abc", exp));
        assert_eq!(routing(&t).as_deref(), Some("did:plc:abc"));
        assert!(verify(&other, &t).is_none(), "another server's key");
        // the account, the id and the time are all under the MAC
        let parts: Vec<&str> = t.split('.').collect();
        let forged = format!("tkt-{}.{}.{}.{}", b64u(b"did:plc:xyz"), parts[1], parts[2], parts[3]);
        assert!(verify(&key, &forged).is_none());
        let later = format!("{}.{}.{}.{}", parts[0], parts[1], exp + 60, parts[3]);
        assert!(verify(&key, &later).is_none());
        let old = now_secs() - 1;
        let spent = format!("{}.{}.{old}.{}", parts[0], parts[1], b64u(mac(&key, "did:plc:abc", parts[1], old)));
        assert!(verify(&key, &spent).is_none(), "past its time");
    }
}

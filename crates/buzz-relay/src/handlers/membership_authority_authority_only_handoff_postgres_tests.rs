//! Postgres-backed test for how a non-member named authority's exception
//! (NIP-MA) follows a handoff: it belongs to the channel's current
//! `membership_authority`, so the outgoing key loses it and the incoming key
//! gains it.

use nostr::Keys;

use super::group_state_postgres_tests::{community, state};
use super::membership_authority_authority_only_postgres_tests::{
    authenticate, authority_channel, members_only, publish_on, req_on,
};
use super::membership_authority_list_postgres_tests::{list, list_signed, naming, now, Sealed};
use super::membership_authority_postgres_tests::with_flag;

/// In a members-only community, the outgoing authority of a channel (a
/// non-member) loses what the exception gave it the moment it hands the channel
/// to another non-member key: its open socket reads nothing of the channel and
/// publishes nothing, and a new AUTH is refused (it names no channel any
/// more); the incoming key is admitted and reads and publishes.
/// Mutation: key the exception on anything but the channel's current
/// `membership_authority` (for example the creator's recorded authority or the
/// list's signer) → the outgoing key still reads, or the incoming key doesn't →
/// RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn the_exception_follows_a_handoff() {
    let state = members_only(&with_flag(&state().await, true));
    let tenant = community(&state, "authority-only-handoff").await;
    let (creator, outgoing, incoming, owner) = (
        Keys::generate(),
        Keys::generate(),
        Keys::generate(),
        Keys::generate(),
    );
    let hex = |k: &Keys| k.public_key().to_hex();
    let channel = authority_channel(&state, &tenant, &creator, &outgoing, "private").await;
    let t = now();

    let (old_conn, ok, mut old_rx) = authenticate(&state, &tenant, &outgoing).await;
    assert!(ok, "the named authority is admitted");
    let first = list(&tenant, &channel, t - 100, &[(&hex(&owner), "owner")]);
    publish_on(&state, &tenant, &old_conn, first)
        .await
        .expect("its list");
    let by_d = serde_json::json!({"kinds": [39002, 39000], "#d": [channel.channel.to_string()]});
    assert_eq!(
        req_on(&state, &old_conn, &mut old_rx, by_d.clone())
            .await
            .expect("reads")
            .len(),
        2,
        "before the handoff it reads the channel's metadata and list"
    );

    // The handoff to a key that is no member either.
    let handoff = list_signed(
        &tenant,
        &channel,
        &outgoing,
        t - 90,
        &[(&hex(&owner), "owner")],
        naming(&hex(&incoming)),
    );
    publish_on(&state, &tenant, &old_conn, handoff)
        .await
        .expect("the handoff");

    // The outgoing key: its open socket reads and publishes nothing more.
    let served = req_on(&state, &old_conn, &mut old_rx, by_d.clone())
        .await
        .expect("served");
    assert!(
        served.is_empty(),
        "the outgoing key reads nothing: {served:?}"
    );
    let again = list(&tenant, &channel, t - 80, &[(&hex(&owner), "owner")]);
    assert!(
        publish_on(&state, &tenant, &old_conn, again).await.is_err(),
        "and publishes nothing"
    );
    let (_, ok, _) = authenticate(&state, &tenant, &outgoing).await;
    assert!(!ok, "a new AUTH names no channel of its any more");

    // The incoming key.
    let (new_conn, ok, mut new_rx) = authenticate(&state, &tenant, &incoming).await;
    assert!(ok, "the incoming key is admitted");
    let next = Sealed {
        authority: incoming.clone(),
        creator: creator.clone(),
        channel: channel.channel,
    };
    let list_now = list(&tenant, &next, t - 70, &[(&hex(&owner), "owner")]);
    publish_on(&state, &tenant, &new_conn, list_now)
        .await
        .expect("the incoming key's list");
    assert_eq!(
        req_on(&state, &new_conn, &mut new_rx, by_d)
            .await
            .expect("reads")
            .len(),
        3,
        "and reads the metadata, its list and the handoff list that named it"
    );
}

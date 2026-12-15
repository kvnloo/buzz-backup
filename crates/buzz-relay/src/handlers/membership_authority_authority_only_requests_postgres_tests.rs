//! Postgres-backed tests for what a key that is no community member but is a
//! channel's named membership authority may do with membership requests in a
//! members-only community (NIP-MA): read its channels' pending requests and
//! publish its decisions on them, and nothing beyond.

use nostr::{EventBuilder, Keys, Kind, Tag};

use super::group_state_postgres_tests::{community, state};
use super::membership_authority_authority_only_postgres_tests::{
    authenticate, authority_channel, count_on, members_only, publish_on, req_on,
};
use super::membership_authority_postgres_tests::with_flag;
use super::membership_request_postgres_tests::plant_request;

const REQUEST_KINDS: [u32; 4] = [9000, 9001, 9021, 9022];

/// A non-member named authority reads its own channels' pending requests over
/// REQ and COUNT, and publishes its decisions on them, in private and open
/// channels; it can't decide another authority's request, can't publish a
/// message or an add in its own channel, can't read another kind or the
/// requests it sent or is named in elsewhere, and a read naming another
/// channel serves nothing of it.
/// Mutation: drop kind:9023 from `authority_only_may_write` → the decision is
/// refused (RED); drop the request kinds from `authority_only_may_read` → the
/// read is refused (RED); keep `involved_in` for it → the request it sent in
/// another channel is served (RED); drop the guard from ingest, REQ or COUNT
/// → the message, the add or the kind:9 read goes through (RED).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_non_member_authority_reads_its_pending_requests_and_decides_them() {
    let state = members_only(&with_flag(&state().await, true));
    let tenant = community(&state, "authority-only-requests").await;
    let (creator, authority, other, requester) = (
        Keys::generate(),
        Keys::generate(),
        Keys::generate(),
        Keys::generate(),
    );
    let private = authority_channel(&state, &tenant, &creator, &authority, "private").await;
    let open = authority_channel(&state, &tenant, &creator, &authority, "open").await;
    let foreign = authority_channel(&state, &tenant, &creator, &other, "private").await;
    let sent_elsewhere = authority_channel(&state, &tenant, &creator, &other, "private").await;
    let in_private = plant_request(&state, &tenant, private.channel, &requester, 9021).await;
    let in_open = plant_request(&state, &tenant, open.channel, &requester, 9021).await;
    let in_foreign = plant_request(&state, &tenant, foreign.channel, &requester, 9021).await;
    // A request the authority itself sent to another authority's channel.
    let own_elsewhere =
        plant_request(&state, &tenant, sent_elsewhere.channel, &authority, 9021).await;

    let (conn, ok, mut rx) = authenticate(&state, &tenant, &authority).await;
    assert!(ok, "the named authority is admitted");

    // Reads.
    let pending = serde_json::json!({"kinds": REQUEST_KINDS});
    let mut expected = vec![in_private.id.to_hex(), in_open.id.to_hex()];
    expected.sort();
    assert_eq!(
        req_on(&state, &conn, &mut rx, pending.clone())
            .await
            .expect("pending requests"),
        expected,
        "its channels' pending requests, nobody else's and none it sent"
    );
    assert_eq!(
        count_on(&state, &conn, &mut rx, pending.clone())
            .await
            .expect("count"),
        2
    );
    for (name, channel) in [("foreign", &foreign), ("sent", &sent_elsewhere)] {
        let named =
            serde_json::json!({"kinds": REQUEST_KINDS, "#h": [channel.channel.to_string()]});
        let served = req_on(&state, &conn, &mut rx, named.clone()).await;
        assert!(
            served.as_ref().map_or(true, |ids| ids.is_empty()),
            "{name}: {served:?}"
        );
        assert!(count_on(&state, &conn, &mut rx, named)
            .await
            .map_or(true, |n| n == 0));
    }
    for filter in [
        serde_json::json!({"kinds": [9], "#h": [open.channel.to_string()]}),
        serde_json::json!({"kinds": [9021, 9], "#h": [open.channel.to_string()]}),
    ] {
        let served = req_on(&state, &conn, &mut rx, filter.clone()).await;
        assert!(served.is_err(), "{filter}: {served:?}");
    }

    // Decisions: its own channels' requests, private and open.
    let decide = |channel: &super::membership_authority_list_postgres_tests::Sealed,
                  request: &nostr::Event,
                  verdict: &str| {
        EventBuilder::new(Kind::Custom(9023), "no")
            .tags([
                Tag::parse(["h", &channel.channel.to_string()]).expect("h"),
                Tag::parse(["e", &request.id.to_hex(), "", "request"]).expect("e"),
                Tag::parse(["p", &request.pubkey.to_hex(), "", verdict]).expect("p"),
            ])
            .sign_with_keys(&authority)
            .expect("sign decision")
    };
    for (channel, request) in [(&private, &in_private), (&open, &in_open)] {
        let result = publish_on(&state, &tenant, &conn, decide(channel, request, "declined")).await;
        assert!(result.is_ok(), "decision in its own channel: {result:?}");
    }
    // Not another authority's request, whatever channel it names.
    let result = publish_on(
        &state,
        &tenant,
        &conn,
        decide(&foreign, &in_foreign, "declined"),
    )
    .await;
    assert!(result.is_err(), "another authority's request: {result:?}");
    // The settled requests are no longer pending.
    assert_eq!(
        req_on(&state, &conn, &mut rx, pending)
            .await
            .expect("pending"),
        Vec::<String>::new()
    );
    let _ = own_elsewhere;

    // Nothing else in its own channel: a message, an add.
    for (kind, channel) in [(9u16, &private), (9000, &open)] {
        let mut tags = vec![Tag::parse(["h", &channel.channel.to_string()]).expect("h")];
        if kind == 9000 {
            tags.push(Tag::parse(["p", &Keys::generate().public_key().to_hex()]).expect("p"));
        }
        let event = EventBuilder::new(Kind::Custom(kind), "x")
            .tags(tags)
            .sign_with_keys(&authority)
            .expect("sign");
        let result = publish_on(&state, &tenant, &conn, event).await;
        assert!(
            result
                .as_ref()
                .is_err_and(|e| e.contains("not a relay member")),
            "kind {kind}: {result:?}"
        );
    }
}

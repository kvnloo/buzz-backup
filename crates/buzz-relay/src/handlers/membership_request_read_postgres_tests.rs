//! Postgres-backed tests for who reads a channel's membership requests and
//! decisions (NIP-MA) over REQ, COUNT and the HTTP bridge. Requests are
//! stored directly, as the relay will store them. The readers are the
//! authority, who is not a member, a requester, a person a decision names,
//! and a member: each reads what the spec gives it and no more.

use std::sync::Arc;

use buzz_core::TenantContext;
use nostr::{Event, Keys};
use uuid::Uuid;

use super::authority_metadata_postgres_tests::{count, http_read};
use super::group_state_postgres_tests::{community, state, test_conn};
use super::membership_authority_list_postgres_tests::{
    list_signed, naming, publish, sealed, Sealed,
};
use super::membership_authority_postgres_tests::with_flag;
use super::membership_request_postgres_tests::{decide, plant_owner, plant_request};
use crate::state::AppState;

/// What one REQ answered: the ids it served, or the reason it was closed.
async fn req(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    reader: &Keys,
    filter: serde_json::Value,
) -> Result<Vec<String>, String> {
    let (conn, mut frames) = test_conn(tenant, reader);
    let filter: nostr::Filter = serde_json::from_value(filter).expect("filter");
    crate::handlers::req::handle_req("r".into(), vec![filter], vec![None], conn, state.clone())
        .await;
    let mut ids = Vec::new();
    while let Ok(frame) = frames.try_recv() {
        let axum::extract::ws::Message::Text(text) = frame else {
            continue;
        };
        let message: serde_json::Value = serde_json::from_str(&text).expect("relay frame");
        match message[0].as_str() {
            Some("EVENT") => ids.push(message[2]["id"].as_str().expect("id").to_owned()),
            Some("EOSE") => {
                ids.sort();
                return Ok(ids);
            }
            Some("CLOSED") => return Err(message[2].as_str().unwrap_or_default().to_owned()),
            other => panic!("unexpected frame {other:?}: {text}"),
        }
    }
    panic!("no EOSE; events so far: {ids:?}");
}

pub(super) fn ids(events: &[&Event]) -> Vec<String> {
    let mut ids: Vec<String> = events.iter().map(|event| event.id.to_hex()).collect();
    ids.sort();
    ids
}

/// Every way to read: REQ, COUNT and the bridge's `/query` and `/count`, for
/// `filter`. All four must agree on `expected`, so COUNT counts exactly what
/// the read returns, and the bridge is no wider or narrower.
pub(super) async fn assert_reads(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    who: &Keys,
    label: &str,
    filter: serde_json::Value,
    expected: Vec<String>,
) {
    let served = req(state, tenant, who, filter.clone()).await;
    assert_eq!(served, Ok(expected.clone()), "{label}: REQ");
    assert_eq!(
        count(state, tenant, who, filter.clone()).await,
        expected.len() as u64,
        "{label}: COUNT"
    );
    let (bridge, bridge_count) = http_read(state, tenant, who, filter).await;
    assert_eq!(bridge, expected, "{label}: /query");
    assert_eq!(bridge_count, expected.len() as u64, "{label}: /count");
}

struct World {
    state: Arc<AppState>,
    tenant: TenantContext,
    sealed: Sealed,
}

async fn world(name: &str) -> World {
    let state = with_flag(&state().await, true);
    let tenant = community(&state, name).await;
    let sealed = sealed(&state, &tenant).await;
    World {
        state,
        tenant,
        sealed,
    }
}

const REQUEST_KINDS: [u16; 4] = [9000, 9001, 9021, 9022];

pub(super) fn filter(channel: Option<Uuid>, kinds: &[u16]) -> serde_json::Value {
    match channel {
        Some(channel) => serde_json::json!({"kinds": kinds, "#h": [channel.to_string()]}),
        None => serde_json::json!({"kinds": kinds}),
    }
}

/// In a private channel with an authority, with requests stored for it:
///
/// - the authority (no member) reads the requests that are still pending, of
///   every kind and from everyone, and none that is decided;
/// - a requester reads its own requests, pending or decided, and the decision
///   that settled them; nobody else's;
/// - a person a decision names reads it, and the requests of nobody else;
/// - a member reads everything the channel holds, as in any channel;
/// - a stranger reads nothing, and a filter with other kinds gains no more.
///
/// The reads with and without `#h` agree.
/// Mutation: drop the pending arm, the own-request arm, or the decision arm in
/// `push_request_arms`, or the authority half of `request_read_channels` → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn the_people_a_request_concerns_read_it_and_nobody_else_does() {
    let w = world("request-reads").await;
    let (state, tenant, sealed) = (&w.state, &w.tenant, &w.sealed);
    let [joiner, leaver, putter, bystander, stranger, member, asker, target] =
        std::array::from_fn(|_| Keys::generate());
    plant_owner(state, tenant, sealed.channel, &member).await;
    let join = plant_request(state, tenant, sealed.channel, &joiner, 9021).await;
    let leave = plant_request(state, tenant, sealed.channel, &leaver, 9022).await;
    let put = plant_request(state, tenant, sealed.channel, &putter, 9000).await;
    let settled = decide(state, tenant, sealed, &leave, &[&bystander]).await;
    // A decided put names the person it asked about, not the person who
    // asked: the requester reads it as the author of the request it settled.
    let put_done = plant_request(state, tenant, sealed.channel, &asker, 9000).await;
    let put_settled = decide(state, tenant, sealed, &put_done, &[&target]).await;
    let ch = Some(sealed.channel);

    for channel in [ch, None] {
        let label = |who: &str| format!("{who} (#h: {})", channel.is_some());
        // The authority: the pending ones only.
        assert_reads(
            state,
            tenant,
            &sealed.authority,
            &label("authority"),
            filter(channel, &REQUEST_KINDS),
            ids(&[&join, &put]),
        )
        .await;
        // A requester: its own, and the decision on it.
        assert_reads(
            state,
            tenant,
            &leaver,
            &label("a requester with a decided request"),
            filter(channel, &[9022, 9023]),
            ids(&[&leave, &settled]),
        )
        .await;
        assert_reads(
            state,
            tenant,
            &joiner,
            &label("a requester with a pending request"),
            filter(channel, &REQUEST_KINDS),
            ids(&[&join]),
        )
        .await;
        assert_reads(
            state,
            tenant,
            &asker,
            &label("the requester of a decided put"),
            filter(channel, &[9000, 9023]),
            ids(&[&put_done, &put_settled]),
        )
        .await;
        // A person the decision names, who asked for nothing.
        assert_reads(
            state,
            tenant,
            &bystander,
            &label("a person a decision names"),
            filter(channel, &[9000, 9001, 9021, 9022, 9023]),
            ids(&[&settled]),
        )
        .await;
        // A member reads all of it, as in any channel.
        assert_reads(
            state,
            tenant,
            &member,
            &label("a member"),
            filter(channel, &[9000, 9001, 9021, 9022, 9023]),
            ids(&[&join, &leave, &put, &settled, &put_done, &put_settled]),
        )
        .await;
    }
    // A stranger reads nothing: closed when it names the channel, empty when
    // it doesn't.
    assert!(req(state, tenant, &stranger, filter(ch, &REQUEST_KINDS))
        .await
        .is_err());
    assert_reads(
        state,
        tenant,
        &stranger,
        "a stranger",
        filter(None, &REQUEST_KINDS),
        Vec::new(),
    )
    .await;
}

/// A filter that asks for other kinds as well gets only the request rows
/// from a channel its reader may not read: no message, and no other admin
/// command, comes through the arms.
/// Mutation: drop the kind test from an arm of `push_request_arms`, or let
/// `grant_request_reads` keep `channel_id` for a channel outside the scope
/// → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn the_request_arms_open_only_the_request_kinds() {
    let w = world("request-reads-kinds").await;
    let (state, tenant, sealed) = (&w.state, &w.tenant, &w.sealed);
    let joiner = Keys::generate();
    let owner = Keys::generate();
    plant_owner(state, tenant, sealed.channel, &owner).await;
    let join = plant_request(state, tenant, sealed.channel, &joiner, 9021).await;
    // A message and another admin command in the channel, which neither the
    // authority nor the joiner reads.
    let message = super::membership_request_postgres_tests::signed(&owner, 9, sealed.channel, &[]);
    super::membership_request_postgres_tests::store(state, tenant, sealed.channel, &message).await;
    let edit = super::membership_request_postgres_tests::signed(&owner, 9002, sealed.channel, &[]);
    super::membership_request_postgres_tests::store(state, tenant, sealed.channel, &edit).await;
    let ch = Some(sealed.channel);
    for who in [&sealed.authority, &joiner] {
        assert_reads(
            state,
            tenant,
            who,
            "mixed kinds",
            filter(ch, &[9, 9002, 9021]),
            ids(&[&join]),
        )
        .await;
    }
    // Without a request kind the channel stays closed to them.
    for who in [&sealed.authority, &joiner] {
        assert!(req(state, tenant, who, filter(ch, &[9, 9002]))
            .await
            .is_err());
    }
}

/// What a live subscription is sent when `event` is fanned out as the relay
/// fans out a stored event.
async fn fan_out(w: &World, event: &Event) {
    let stored = buzz_core::StoredEvent::new(event.clone(), Some(w.sealed.channel));
    let kind = u32::from(event.kind.as_u16());
    super::event::deliver_persistent_event(
        &w.tenant,
        &w.state,
        &stored,
        kind,
        &event.pubkey.to_hex(),
    )
    .await;
}

/// Live delivery follows the same rule as the history: a request goes to its
/// author and, while it is pending, to the authority; a decision goes to the
/// people it names and to the request's author. A stranger subscribed to the
/// same kinds is sent neither, and one that names the channel is refused.
/// Mutation: drop the request arm of `check_channel_fanout_access`, or its
/// pending test, or the decision readers → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn requests_and_decisions_are_delivered_live_to_the_people_they_concern() {
    use super::authority_metadata_postgres_tests::live_reader;
    use super::membership_authority_list_postgres_tests::live_frames;
    let w = world("request-live").await;
    let (state, tenant, sealed) = (&w.state, &w.tenant, &w.sealed);
    let [joiner, bystander, stranger] = std::array::from_fn(|_| Keys::generate());
    // The bystander has asked for something of its own, which is what lets it
    // name the channel in a subscription at all.
    let own = plant_request(state, tenant, sealed.channel, &bystander, 9022).await;
    let join = plant_request(state, tenant, sealed.channel, &joiner, 9021).await;
    let kinds = [9000, 9001, 9021, 9022, 9023];
    let named = filter(Some(sealed.channel), &kinds);
    let mut authority = live_reader(state, tenant, &sealed.authority, named.clone()).await;
    let mut asker = live_reader(state, tenant, &joiner, named.clone()).await;
    let mut named_person = live_reader(state, tenant, &bystander, named.clone()).await;
    let mut outsider = live_reader(state, tenant, &stranger, filter(None, &kinds)).await;

    fan_out(&w, &join).await;
    let id = |event: &Event| ("EVENT".to_owned(), event.id.to_hex());
    assert_eq!(
        live_frames(&mut authority).await,
        vec![id(&join)],
        "authority"
    );
    assert_eq!(live_frames(&mut asker).await, vec![id(&join)], "its author");
    assert!(
        live_frames(&mut named_person).await.is_empty(),
        "someone else's request"
    );
    let _ = &own;
    assert!(live_frames(&mut outsider).await.is_empty());

    let settled = decide(state, tenant, sealed, &join, &[&bystander]).await;
    fan_out(&w, &settled).await;
    assert_eq!(
        live_frames(&mut asker).await,
        vec![id(&settled)],
        "the requester"
    );
    assert_eq!(
        live_frames(&mut named_person).await,
        vec![id(&settled)],
        "a named person"
    );
    assert!(
        live_frames(&mut authority).await.is_empty(),
        "its own decision"
    );
    assert!(live_frames(&mut outsider).await.is_empty());

    // Once decided, a request is no longer the authority's to be sent.
    fan_out(&w, &join).await;
    assert!(
        live_frames(&mut authority).await.is_empty(),
        "decided, not pending"
    );
    assert_eq!(
        live_frames(&mut asker).await,
        vec![id(&join)],
        "its author, still"
    );
}

/// A channel the authority handed back to the relay drops its pending requests
/// and keeps the rest: the requests the authority decided and their decisions
/// stay readable to the people they concern, as before. The pending request is
/// gone for everyone, and the old authority reads nothing of the channel.
/// Mutation: keep `membership_authority IS NOT NULL` in the second half of
/// `REQUEST_READ_CHANNELS_SQL` → the requester and the named person read
/// nothing, RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_channel_handed_back_keeps_the_readers_of_decided_requests() {
    let w = world("request-reads-after-none").await;
    let (state, tenant, sealed) = (&w.state, &w.tenant, &w.sealed);
    let [joiner, leaver, bystander, stranger, member] = std::array::from_fn(|_| Keys::generate());
    plant_owner(state, tenant, sealed.channel, &member).await;
    let join = plant_request(state, tenant, sealed.channel, &joiner, 9021).await;
    let leave = plant_request(state, tenant, sealed.channel, &leaver, 9022).await;
    let settled = decide(state, tenant, sealed, &leave, &[&bystander]).await;
    assert!(super::membership_request_postgres_tests::live(state, tenant, &join).await);

    let t = super::membership_authority_list_postgres_tests::now();
    let handoff = list_signed(
        tenant,
        sealed,
        &sealed.authority,
        t - 60,
        &[(&member.public_key().to_hex(), "owner")],
        naming("none"),
    );
    publish(state, tenant, &sealed.authority, handoff)
        .await
        .expect("handoff to none");
    assert!(
        !super::membership_request_postgres_tests::live(state, tenant, &join).await,
        "the pending request went with the authority"
    );

    let kinds = [9000, 9001, 9021, 9022, 9023];
    for channel in [Some(sealed.channel), None] {
        let f = filter(channel, &kinds);
        let label = |who: &str| format!("{who} (#h: {})", channel.is_some());
        assert_reads(
            state,
            tenant,
            &leaver,
            &label("requester"),
            f.clone(),
            ids(&[&leave, &settled]),
        )
        .await;
        assert_reads(
            state,
            tenant,
            &bystander,
            &label("named person"),
            f.clone(),
            ids(&[&settled]),
        )
        .await;
        for (who, name) in [
            (&joiner, "withdrawn requester"),
            (&stranger, "stranger"),
            (&sealed.authority, "old authority"),
        ] {
            if channel.is_some() {
                // Naming a channel one reads nothing of is refused.
                assert_eq!(
                    req(state, tenant, who, f.clone()).await,
                    Err("restricted: not a channel member".to_owned()),
                    "{}",
                    label(name)
                );
            } else {
                assert_reads(state, tenant, who, &label(name), f.clone(), vec![]).await;
            }
        }
    }
}

/// A key that becomes a channel's authority while its subscription is open
/// hears that channel's requests without resubscribing: the subscription
/// named the channel, and the fan-out gate, not the scope the subscription
/// was granted when it opened, decides each event.
/// Mutation: grant a request-reading filter only the channels the reader
/// reads at REQ time (`reads_channel` in the live scope of `handle_req`) → the
/// request goes unheard, RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_new_authority_hears_requests_without_resubscribing() {
    use super::authority_metadata_postgres_tests::live_reader;
    use super::membership_authority_list_postgres_tests::{live_frames, now};
    let w = world("request-live-handoff").await;
    let (state, tenant, mine) = (&w.state, &w.tenant, &w.sealed);
    // The key already is the authority of `mine`, which is what lets its
    // subscription name channels at all; `theirs` is handed to it later.
    let theirs = sealed(state, tenant).await;
    let [joiner, member] = std::array::from_fn(|_| Keys::generate());
    plant_owner(state, tenant, theirs.channel, &member).await;
    let kinds = [9000, 9001, 9021, 9022];
    let named = serde_json::json!({
        "kinds": kinds,
        "#h": [mine.channel.to_string(), theirs.channel.to_string()],
    });
    let mut heard = live_reader(state, tenant, &mine.authority, named).await;

    let before = plant_request(state, tenant, theirs.channel, &joiner, 9021).await;
    super::membership_authority_postgres_tests::count_events(state, tenant, theirs.channel, 9021)
        .await;
    fan_out_to(&w, &before, theirs.channel).await;
    assert!(
        live_frames(&mut heard).await.is_empty(),
        "not the authority of that channel yet"
    );

    let t = now();
    let handoff = list_signed(
        tenant,
        &theirs,
        &theirs.authority,
        t - 60,
        &[(&member.public_key().to_hex(), "owner")],
        naming(&mine.authority.public_key().to_hex()),
    );
    publish(state, tenant, &theirs.authority, handoff)
        .await
        .expect("handoff");
    let after = plant_request(state, tenant, theirs.channel, &Keys::generate(), 9021).await;
    fan_out_to(&w, &after, theirs.channel).await;
    assert_eq!(
        live_frames(&mut heard).await,
        vec![("EVENT".to_owned(), after.id.to_hex())],
        "the new authority hears the new request"
    );
}

async fn fan_out_to(w: &World, event: &Event, channel: Uuid) {
    let stored = buzz_core::StoredEvent::new(event.clone(), Some(channel));
    let kind = u32::from(event.kind.as_u16());
    super::event::deliver_persistent_event(
        &w.tenant,
        &w.state,
        &stored,
        kind,
        &event.pubkey.to_hex(),
    )
    .await;
}

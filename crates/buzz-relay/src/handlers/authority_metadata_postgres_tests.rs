//! Postgres-backed tests for who reads a private authority channel's
//! kind:39000 beyond its members (NIP-MA): its authority, always, and its
//! creator until the authority's first list. Neither is a member. Every read
//! path is covered: REQ, COUNT, `/query`, `/count` and live delivery.

use std::sync::Arc;

use buzz_core::TenantContext;
use nostr::Keys;
use uuid::Uuid;

use super::group_state_postgres_tests::{community, create_channel, req_event_ids, state};
use super::membership_authority_postgres_tests::with_flag;
use crate::state::AppState;

/// A private channel naming a fresh authority, created by a fresh creator.
pub(super) struct Sealed {
    pub(super) channel: Uuid,
    pub(super) creator: Keys,
    pub(super) authority: Keys,
}

pub(super) async fn sealed(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    visibility: &str,
) -> Sealed {
    let (creator, authority) = (Keys::generate(), Keys::generate());
    let channel = create_channel(
        state,
        tenant,
        &creator,
        &[
            &["visibility", visibility],
            &["membership_authority", &authority.public_key().to_hex()],
        ],
    )
    .await;
    Sealed {
        channel,
        creator,
        authority,
    }
}

/// One WebSocket COUNT as `reader`: what the relay counts for `filter`.
pub(super) async fn count(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    reader: &Keys,
    filter: serde_json::Value,
) -> u64 {
    let (conn, mut frames) = super::group_state_postgres_tests::test_conn(tenant, reader);
    let filter: nostr::Filter = serde_json::from_value(filter).expect("filter");
    crate::handlers::count::handle_count("c".into(), vec![filter], conn, state.clone()).await;
    while let Ok(frame) = frames.try_recv() {
        let axum::extract::ws::Message::Text(text) = frame else {
            continue;
        };
        let message: serde_json::Value = serde_json::from_str(&text).expect("relay frame");
        match message[0].as_str() {
            Some("COUNT") => return message[2]["count"].as_u64().expect("count"),
            other => panic!("unexpected frame {other:?}: {text}"),
        }
    }
    panic!("no COUNT reply");
}

/// `POST /query` and `POST /count` as `reader`: the ids of the rows the filter
/// returns and the number it counts, both through the production handlers.
pub(super) async fn http_read(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    reader: &Keys,
    filter: serde_json::Value,
) -> (Vec<String>, u64) {
    let filters = serde_json::json!([filter]);
    let rows =
        crate::api::bridge::query_member_events_as(state, tenant, reader.public_key(), &filters)
            .await
            .expect("query");
    let mut ids: Vec<String> = rows
        .iter()
        .map(|row| row["id"].as_str().expect("id").to_string())
        .collect();
    ids.sort();
    let counted =
        crate::api::bridge::count_member_events_as(state, tenant, reader.public_key(), &filters)
            .await
            .expect("count");
    (ids, counted)
}

/// A connected `reader` holding one live REQ for `filter`, as the relay
/// registers it: its frames after the history's EOSE are what live delivery
/// sends.
pub(super) async fn live_reader(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    reader: &Keys,
    filter: serde_json::Value,
) -> tokio::sync::mpsc::Receiver<axum::extract::ws::Message> {
    let (conn, mut frames) = super::group_state_postgres_tests::test_conn(tenant, reader);
    state.conn_manager.register(
        conn.conn_id,
        conn.send_tx.clone(),
        conn.ctrl_tx.clone(),
        tokio::sync::mpsc::channel(1).0,
        None,
        conn.cancel.clone(),
        conn.tenant.community(),
        Arc::clone(&conn.backpressure_count),
        Arc::clone(&conn.subscriptions),
        3,
        crate::state::CommunityConnectionControl::new(conn.cancel.clone()),
    );
    state
        .conn_manager
        .set_authenticated_pubkey(conn.conn_id, reader.public_key().to_bytes().to_vec());
    let filter: nostr::Filter = serde_json::from_value(filter).expect("filter");
    crate::handlers::req::handle_req("live".into(), vec![filter], vec![None], conn, state.clone())
        .await;
    // Drain the history: everything up to and including EOSE.
    loop {
        let frame = tokio::time::timeout(std::time::Duration::from_secs(10), frames.recv())
            .await
            .expect("history in time")
            .expect("open connection");
        if let axum::extract::ws::Message::Text(text) = frame {
            if text.contains("\"EOSE\"") {
                return frames;
            }
        }
    }
}

/// The ids of the EVENT frames a live connection was sent since the last read.
pub(super) async fn live_events(
    frames: &mut tokio::sync::mpsc::Receiver<axum::extract::ws::Message>,
) -> Vec<String> {
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let mut seen = Vec::new();
    while let Ok(frame) = frames.try_recv() {
        let axum::extract::ws::Message::Text(text) = frame else {
            continue;
        };
        let message: serde_json::Value = serde_json::from_str(&text).expect("relay frame");
        if message[0] == "EVENT" {
            seen.push(message[2]["id"].as_str().unwrap_or_default().to_owned());
        }
    }
    seen
}

/// The channel's kind:39000 id, as the database holds it.
pub(super) async fn metadata_id(state: &AppState, tenant: &TenantContext, channel: Uuid) -> String {
    super::group_state_postgres_tests::metadata_event_id(state, tenant, channel).await
}

/// In a private authority channel its authority and its creator, who are not
/// members, read the channel's kind:39000 over REQ, COUNT, `/query` and
/// `/count`; an outsider reads nothing. They read that kind only: not the
/// channel's kind:39001, and not another authority channel's kind:39000.
/// Mutation: drop `grant_group_metadata` in the REQ path, the COUNT path or
/// the bridge → the matching path goes RED; drop the bridge's
/// `group_metadata_admitted` pass-through → `/query` goes RED; admit every
/// kind in the `push_channel_scope` arm → the 39001 row goes RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn the_authority_and_the_creator_read_the_metadata_of_a_private_authority_channel() {
    let state = with_flag(&state().await, true);
    let tenant = community(&state, "authority-metadata-read").await;
    let sealed = sealed(&state, &tenant, "private").await;
    let other = self::sealed(&state, &tenant, "private").await;
    let outsider = Keys::generate();
    let channel = sealed.channel.to_string();
    let metadata = metadata_id(&state, &tenant, sealed.channel).await;
    let other_metadata = metadata_id(&state, &tenant, other.channel).await;

    let by_d = serde_json::json!({"kinds": [39000], "#d": [channel]});
    let both_kinds = serde_json::json!({"kinds": [39000, 39001], "#d": [channel]});
    let two_channels =
        serde_json::json!({"kinds": [39000], "#d": [channel, other.channel.to_string()]});
    for (who, name, reads) in [
        (&sealed.authority, "the authority", true),
        (&sealed.creator, "the creator", true),
        (&outsider, "an outsider", false),
        (&other.authority, "another channel's authority", false),
    ] {
        let expected = if reads {
            vec![metadata.clone()]
        } else {
            vec![]
        };
        assert_eq!(
            req_event_ids(&state, &tenant, who, by_d.clone()).await,
            expected,
            "REQ: {name}"
        );
        assert_eq!(
            count(&state, &tenant, who, by_d.clone()).await,
            expected.len() as u64,
            "COUNT: {name}"
        );
        assert_eq!(
            http_read(&state, &tenant, who, by_d.clone()).await,
            (expected.clone(), expected.len() as u64),
            "/query and /count: {name}"
        );
        // Only the kind:39000 is granted, though the filter asks for more.
        assert_eq!(
            req_event_ids(&state, &tenant, who, both_kinds.clone()).await,
            expected,
            "REQ, two kinds: {name}"
        );
        assert_eq!(
            http_read(&state, &tenant, who, both_kinds.clone()).await,
            (expected.clone(), expected.len() as u64),
            "/query and /count, two kinds: {name}"
        );
    }
    // Naming two channels, each reader gets only its own.
    for (who, expected) in [
        (&sealed.authority, vec![metadata.clone()]),
        (&other.authority, vec![other_metadata.clone()]),
        (&sealed.creator, vec![metadata.clone()]),
    ] {
        let mut got = req_event_ids(&state, &tenant, who, two_channels.clone()).await;
        got.sort();
        assert_eq!(got, expected);
    }
}

/// The grant is for a private channel that names an authority: an ordinary
/// private channel is still unread by a stranger, and an open authority
/// channel's metadata is still public. (The database tests pin the grant's
/// own scope, `only_a_private_authority_channel_grants_its_metadata`.)
#[tokio::test]
#[ignore = "requires Postgres"]
async fn an_ordinary_or_open_channel_grants_nothing_new() {
    let state = with_flag(&state().await, true);
    let tenant = community(&state, "authority-metadata-scope").await;
    let creator = Keys::generate();
    let ordinary = create_channel(&state, &tenant, &creator, &[&["visibility", "private"]]).await;
    let stranger = Keys::generate();
    let by_d = |channel: Uuid| serde_json::json!({"kinds": [39000], "#d": [channel.to_string()]});
    // The creator of an ordinary private channel is its owner and reads it.
    assert_eq!(
        req_event_ids(&state, &tenant, &creator, by_d(ordinary))
            .await
            .len(),
        1
    );
    assert!(req_event_ids(&state, &tenant, &stranger, by_d(ordinary))
        .await
        .is_empty());

    let open = sealed(&state, &tenant, "open").await;
    for who in [&stranger, &open.creator, &open.authority] {
        assert_eq!(
            req_event_ids(&state, &tenant, who, by_d(open.channel))
                .await
                .len(),
            1,
            "an open channel's metadata is public"
        );
    }
}

/// Live delivery follows the read rule: when the relay re-signs the channel's
/// kind:39000, its authority and its creator, who hold a subscription on it,
/// are sent the new event; an outsider's subscription is not.
/// Mutation: drop the kind:39000 arm of the fan-out gate
/// (`group_metadata_readers` in `check_channel_fanout_access`) → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_resigned_metadata_event_reaches_the_authority_and_the_creator_live() {
    let state = with_flag(&state().await, true);
    let tenant = community(&state, "authority-metadata-live").await;
    let sealed = sealed(&state, &tenant, "private").await;
    let outsider = Keys::generate();
    let filter = serde_json::json!({"kinds": [39000], "#d": [sealed.channel.to_string()]});

    let mut authority = live_reader(&state, &tenant, &sealed.authority, filter.clone()).await;
    let mut creator = live_reader(&state, &tenant, &sealed.creator, filter.clone()).await;
    let mut stranger = live_reader(&state, &tenant, &outsider, filter).await;

    super::side_effects::emit_group_discovery_events(&tenant, &state, sealed.channel)
        .await
        .expect("re-sign the discovery events");
    let fresh = metadata_id(&state, &tenant, sealed.channel).await;

    assert_eq!(live_events(&mut authority).await, vec![fresh.clone()]);
    assert_eq!(live_events(&mut creator).await, vec![fresh]);
    assert!(live_events(&mut stranger).await.is_empty());
}

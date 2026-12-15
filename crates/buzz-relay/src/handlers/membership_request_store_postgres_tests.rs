//! Postgres-backed tests for storing membership requests (NIP-MA) through
//! the real ingest path: each of the four kinds is stored pending and applies
//! nothing, a request that changes nothing is answered and dropped, the
//! checks are the ordinary ones, and a key's pending requests are capped.

use std::sync::Arc;

use buzz_core::TenantContext;
use nostr::Keys;
use uuid::Uuid;

use super::group_state_postgres_tests::{community, create_channel, edit_channel, state};
use super::groups::GROUP_PEOPLE_ONLY;
use super::groups_postgres_tests::person_and_agent;
use super::membership_authority_list_postgres_tests::{
    list_signed, now, publish, publish_message, roster, Sealed,
};
use super::membership_authority_postgres_tests::{
    added_notices, member_rows, refused_with, with_flag,
};
use super::membership_request_postgres_tests::{rows, signed};
use crate::state::AppState;

/// A channel that names a fresh authority, with `extra` create tags.
pub(super) async fn authority_channel(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    extra: &[&[&str]],
) -> Sealed {
    let (creator, authority) = (Keys::generate(), Keys::generate());
    let named = authority.public_key().to_hex();
    let authority_tag = ["membership_authority", named.as_str()];
    let mut tags: Vec<&[&str]> = vec![&authority_tag];
    tags.extend_from_slice(extra);
    let channel = create_channel(state, tenant, &creator, &tags).await;
    Sealed {
        authority,
        creator,
        channel,
    }
}

/// The authority publishes a list of `members` (key, role) dated `at`.
pub(super) async fn publish_list(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    sealed: &Sealed,
    at: u64,
    members: &[(&Keys, &str)],
) {
    let hexes: Vec<(String, &str)> = members
        .iter()
        .map(|(keys, role)| (keys.public_key().to_hex(), *role))
        .collect();
    let pairs: Vec<(&str, &str)> = hexes.iter().map(|(k, r)| (k.as_str(), *r)).collect();
    let channel_type: String = sqlx::query_scalar(
        "SELECT channel_type::text FROM channels WHERE community_id = $1 AND id = $2",
    )
    .bind(tenant.community().as_uuid())
    .bind(sealed.channel)
    .fetch_one(state.db.pool())
    .await
    .expect("channel type");
    let event = list_signed(tenant, sealed, &sealed.authority, at, &pairs, |tags| {
        tags.retain(|tag| tag[0] != "t");
        tags.push(vec!["t".into(), channel_type]);
    });
    publish(state, tenant, &sealed.authority, event)
        .await
        .expect("publish the list");
}

/// Ingest a request of `kind` that `signer` signs; `Ok` is the relay's `OK`
/// message.
pub(super) async fn send(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    signer: &Keys,
    kind: u16,
    channel: Uuid,
    extra: &[&[&str]],
) -> Result<String, String> {
    publish_message(state, tenant, signer, signed(signer, kind, channel, extra)).await
}

pub(super) fn hex(keys: &Keys) -> String {
    keys.public_key().to_hex()
}

pub(super) async fn events_in(state: &AppState, tenant: &TenantContext, channel: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM events WHERE community_id = $1 AND channel_id = $2")
        .bind(tenant.community().as_uuid())
        .bind(channel)
        .fetch_one(state.db.pool())
        .await
        .expect("count events")
}

pub(super) fn pending(result: Result<String, String>) {
    let message = result.expect("accepted");
    assert!(message.starts_with("pending:"), "{message:?}");
}

/// Every request kind is stored pending: `OK` starts with `pending:`, the
/// event and its row are written, and nothing else is: the roster is the
/// list's, no member row and no notice is made, and no other event is
/// stored. Sending the same request again is a duplicate.
/// Mutation: make `authority_request` false in `ingest_event_in_mode` → the
/// request falls through to the ordinary path, which is refused → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn each_request_kind_is_stored_pending_and_applies_nothing() {
    let state = with_flag(&state().await, true);
    let tenant = community(&state, "request-store").await;
    let sealed = authority_channel(&state, &tenant, &[&["visibility", "open"]]).await;
    let (owner, member, joiner, newcomer) = (
        Keys::generate(),
        Keys::generate(),
        Keys::generate(),
        Keys::generate(),
    );
    publish_list(
        &state,
        &tenant,
        &sealed,
        now(),
        &[(&owner, "owner"), (&member, "member")],
    )
    .await;
    let channel = sealed.channel;
    let (roster_before, events_before, members_before, notices_before) = (
        roster(&state, &tenant, channel).await,
        events_in(&state, &tenant, channel).await,
        member_rows(&state, &tenant, channel).await,
        added_notices(&state, &tenant, channel).await,
    );

    let join = signed(&joiner, 9021, channel, &[]);
    pending(publish_message(&state, &tenant, &joiner, join.clone()).await);
    let again = publish_message(&state, &tenant, &joiner, join).await;
    assert_eq!(again.as_deref(), Ok("duplicate:"));
    pending(
        send(
            &state,
            &tenant,
            &owner,
            9000,
            channel,
            &[&["p", &hex(&newcomer)]],
        )
        .await,
    );
    pending(
        send(
            &state,
            &tenant,
            &owner,
            9001,
            channel,
            &[&["p", &hex(&member)]],
        )
        .await,
    );
    pending(send(&state, &tenant, &member, 9022, channel, &[]).await);

    assert_eq!(rows(&state, &tenant, channel).await, 4);
    assert_eq!(events_in(&state, &tenant, channel).await, events_before + 4);
    assert_eq!(roster(&state, &tenant, channel).await, roster_before);
    assert_eq!(member_rows(&state, &tenant, channel).await, members_before);
    assert_eq!(
        added_notices(&state, &tenant, channel).await,
        notices_before
    );
}

/// A request that would change nothing gets an empty, accepted `OK` and is
/// not stored: a join from someone on the list at any role, a put of someone
/// already listed at the role it asks for, a removal of someone already off
/// it. A put that asks for another role than the person has is stored.
/// Mutation: drop the `AlreadyMember` arm, the put's `changes` test or the
/// remove's all-off test in `membership_request::decide` → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_request_that_would_change_nothing_is_answered_and_not_stored() {
    let state = with_flag(&state().await, true);
    let tenant = community(&state, "request-noop").await;
    let sealed = authority_channel(&state, &tenant, &[&["visibility", "open"]]).await;
    let (owner, member, stranger) = (Keys::generate(), Keys::generate(), Keys::generate());
    publish_list(
        &state,
        &tenant,
        &sealed,
        now(),
        &[(&owner, "owner"), (&member, "member")],
    )
    .await;
    let channel = sealed.channel;

    let answered = |result: Result<String, String>| assert_eq!(result.as_deref(), Ok(""));
    answered(send(&state, &tenant, &member, 9021, channel, &[]).await);
    answered(
        send(
            &state,
            &tenant,
            &owner,
            9000,
            channel,
            &[&["p", &hex(&member)]],
        )
        .await,
    );
    answered(
        send(
            &state,
            &tenant,
            &owner,
            9001,
            channel,
            &[&["p", &hex(&stranger)]],
        )
        .await,
    );
    assert_eq!(rows(&state, &tenant, channel).await, 0);

    pending(
        send(
            &state,
            &tenant,
            &owner,
            9000,
            channel,
            &[&["p", &hex(&member), "admin"]],
        )
        .await,
    );
    assert_eq!(rows(&state, &tenant, channel).await, 1);
}

/// The ordinary checks apply, and a put or remove that names several people
/// is refused whole when any one of them is refused: a private channel
/// takes no join; `admin_adds` limits who may put; a group refuses an agent;
/// a member can't remove an owner. Nothing is written by a refusal; a put
/// or remove that names an outsider and a member is stored with both.
/// Mutation: stop refusing in the put's or remove's `refused` arms of
/// `membership_request::decide` → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn the_ordinary_checks_apply_and_a_batch_is_refused_whole() {
    let state = with_flag(&state().await, true);
    let tenant = community(&state, "request-checks").await;

    // A private channel takes no join, by the ingest's own refusal.
    let private = authority_channel(&state, &tenant, &[&["visibility", "private"]]).await;
    let (owner, member, stranger, other) = (
        Keys::generate(),
        Keys::generate(),
        Keys::generate(),
        Keys::generate(),
    );
    publish_list(
        &state,
        &tenant,
        &private,
        now(),
        &[(&owner, "owner"), (&member, "member")],
    )
    .await;
    refused_with(
        send(&state, &tenant, &stranger, 9021, private.channel, &[])
            .await
            .map(drop),
        "restricted: channel is private",
    );
    // ...but a member's put is the way in.
    pending(
        send(
            &state,
            &tenant,
            &member,
            9000,
            private.channel,
            &[&["p", &hex(&stranger)]],
        )
        .await,
    );
    assert_eq!(rows(&state, &tenant, private.channel).await, 1);

    // With `admin_adds` only an owner or admin may put or join.
    let adds = authority_channel(&state, &tenant, &[&["admin_adds", "true"]]).await;
    publish_list(
        &state,
        &tenant,
        &adds,
        now(),
        &[(&owner, "owner"), (&member, "member")],
    )
    .await;
    refused_with(
        send(
            &state,
            &tenant,
            &member,
            9000,
            adds.channel,
            &[&["p", &hex(&other)]],
        )
        .await
        .map(drop),
        "invalid",
    );
    refused_with(
        send(&state, &tenant, &stranger, 9021, adds.channel, &[])
            .await
            .map(drop),
        "only owners and admins",
    );
    assert_eq!(rows(&state, &tenant, adds.channel).await, 0);
    pending(
        send(
            &state,
            &tenant,
            &owner,
            9000,
            adds.channel,
            &[&["p", &hex(&other)]],
        )
        .await,
    );

    // A group holds people: one agent in a put refuses the whole put.
    let group = authority_channel(&state, &tenant, &[&["channel_type", "group"]]).await;
    publish_list(&state, &tenant, &group, now(), &[(&owner, "owner")]).await;
    let (person, agent) = person_and_agent(&state, &tenant).await;
    refused_with(
        send(
            &state,
            &tenant,
            &owner,
            9000,
            group.channel,
            &[&["p", &hex(&person)], &["p", &hex(&agent)]],
        )
        .await
        .map(drop),
        GROUP_PEOPLE_ONLY,
    );
    assert_eq!(rows(&state, &tenant, group.channel).await, 0);
    pending(
        send(
            &state,
            &tenant,
            &owner,
            9000,
            group.channel,
            &[&["p", &hex(&person)]],
        )
        .await,
    );

    // A member can't remove an owner, so a remove that names one along with
    // someone it may remove (or who is already off the list) is refused whole.
    let plain = authority_channel(&state, &tenant, &[]).await;
    publish_list(
        &state,
        &tenant,
        &plain,
        now(),
        &[(&owner, "owner"), (&member, "member")],
    )
    .await;
    let (member_hex, owner_hex, stranger_hex) = (hex(&member), hex(&owner), hex(&stranger));
    let both: [&[&str]; 2] = [&["p", &stranger_hex], &["p", &owner_hex]];
    let result = send(&state, &tenant, &member, 9001, plain.channel, &both).await;
    assert!(result.is_err(), "{result:?}");
    assert_eq!(rows(&state, &tenant, plain.channel).await, 0);
    let mixed: [&[&str]; 2] = [&["p", &member_hex], &["p", &stranger_hex]];
    pending(send(&state, &tenant, &owner, 9001, plain.channel, &mixed).await);
    assert_eq!(rows(&state, &tenant, plain.channel).await, 1);
}

/// A key's pending requests are capped across all four kinds, per key and
/// per channel; the next one is `rate-limited:` and writes nothing. And no
/// request is stored while the channel is archived, a leave included.
/// Mutation: drop the count in `store_request` → RED. (A leave is refused
/// twice, by the ingest archive gate and again under the lock; each guard is
/// bound alone, the second in `buzz-db`.)
#[tokio::test]
#[ignore = "requires Postgres"]
async fn pending_requests_are_capped_per_key_and_none_is_stored_while_archived() {
    let mut state = (*with_flag(&state().await, true)).clone();
    let mut config = (*state.config).clone();
    config.membership_authority_max_pending_per_key = 2;
    state.config = Arc::new(config);
    let state = Arc::new(state);
    let tenant = community(&state, "request-cap").await;
    let sealed = authority_channel(&state, &tenant, &[&["visibility", "open"]]).await;
    let (owner, member) = (Keys::generate(), Keys::generate());
    publish_list(
        &state,
        &tenant,
        &sealed,
        now(),
        &[(&owner, "owner"), (&member, "member")],
    )
    .await;
    let channel = sealed.channel;

    pending(
        send(
            &state,
            &tenant,
            &member,
            9000,
            channel,
            &[&["p", &hex(&Keys::generate())]],
        )
        .await,
    );
    pending(send(&state, &tenant, &member, 9022, channel, &[]).await);
    let third = send(
        &state,
        &tenant,
        &member,
        9000,
        channel,
        &[&["p", &hex(&Keys::generate())]],
    )
    .await;
    refused_with(third.map(drop), "rate-limited:");
    assert_eq!(rows(&state, &tenant, channel).await, 2);
    // Another key has its own allowance.
    pending(
        send(
            &state,
            &tenant,
            &owner,
            9000,
            channel,
            &[&["p", &hex(&Keys::generate())]],
        )
        .await,
    );

    sqlx::query("UPDATE channels SET archived_at = now() WHERE community_id = $1 AND id = $2")
        .bind(tenant.community().as_uuid())
        .bind(channel)
        .execute(state.db.pool())
        .await
        .expect("archive");
    let leaver = Keys::generate();
    publish_list(
        &state,
        &tenant,
        &sealed,
        now() + 1,
        &[(&owner, "owner"), (&leaver, "member")],
    )
    .await;
    refused_with(
        send(&state, &tenant, &leaver, 9022, channel, &[])
            .await
            .map(drop),
        "archived",
    );
    refused_with(
        send(
            &state,
            &tenant,
            &owner,
            9000,
            channel,
            &[&["p", &hex(&Keys::generate())]],
        )
        .await
        .map(drop),
        "archived",
    );
    assert_eq!(rows(&state, &tenant, channel).await, 3);
}

/// The coordinator's group case: an owner or an admin on the list edits a
/// group's `join_role` with a kind:9002, which is accepted in a channel with
/// an authority (only a `membership_authority` tag is refused), and the
/// edit changes what a join would give without making a join apply: a
/// person's kind:9021 in a stream is still stored pending with no member
/// row. In a group `admin_adds` is always on in this relay, so a join is
/// refused there for everyone, and an agent can't be put in it.
/// Mutation: refuse any kind:9002 in a channel with an authority (in the
/// 9002 arm of `validate_admin_event`) → the edits go RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_join_role_edit_is_accepted_in_an_authority_channel_and_joins_stay_requests() {
    let state = with_flag(&state().await, true);
    let tenant = community(&state, "request-join-role").await;
    let (owner, admin, member) = (Keys::generate(), Keys::generate(), Keys::generate());
    let join_role = |channel: Uuid| {
        let state = state.clone();
        let tenant = tenant.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT join_role::text FROM channels WHERE community_id = $1 AND id = $2",
            )
            .bind(tenant.community().as_uuid())
            .bind(channel)
            .fetch_one(state.db.pool())
            .await
            .expect("join_role")
        }
    };

    for channel_type in ["group", "stream"] {
        let sealed = authority_channel(
            &state,
            &tenant,
            &[&["channel_type", channel_type], &["join_role", "member"]],
        )
        .await;
        publish_list(
            &state,
            &tenant,
            &sealed,
            now(),
            &[(&owner, "owner"), (&admin, "admin"), (&member, "member")],
        )
        .await;
        let channel = sealed.channel;
        assert_eq!(join_role(channel).await, "member", "{channel_type}");

        edit_channel(&state, &tenant, &owner, channel, &[&["join_role", "guest"]])
            .await
            .unwrap_or_else(|error| panic!("{channel_type}: owner edit: {error}"));
        assert_eq!(join_role(channel).await, "guest", "{channel_type}");
        edit_channel(
            &state,
            &tenant,
            &admin,
            channel,
            &[&["join_role", "member"]],
        )
        .await
        .unwrap_or_else(|error| panic!("{channel_type}: admin edit: {error}"));
        assert_eq!(join_role(channel).await, "member", "{channel_type}");
        edit_channel(&state, &tenant, &admin, channel, &[&["join_role", "guest"]])
            .await
            .unwrap_or_else(|error| panic!("{channel_type}: admin edit: {error}"));
        assert_eq!(join_role(channel).await, "guest", "{channel_type}");

        let people = member_rows(&state, &tenant, channel).await;
        let joiner = Keys::generate();
        let result = send(&state, &tenant, &joiner, 9021, channel, &[]).await;
        if channel_type == "stream" {
            pending(result);
            assert_eq!(rows(&state, &tenant, channel).await, 1);
        } else {
            refused_with(result.map(drop), "only owners and admins");
            let (_, agent) = person_and_agent(&state, &tenant).await;
            refused_with(
                send(&state, &tenant, &agent, 9021, channel, &[])
                    .await
                    .map(drop),
                "only owners and admins",
            );
            refused_with(
                send(
                    &state,
                    &tenant,
                    &owner,
                    9000,
                    channel,
                    &[&["p", &hex(&agent)]],
                )
                .await
                .map(drop),
                GROUP_PEOPLE_ONLY,
            );
            assert_eq!(rows(&state, &tenant, channel).await, 0);
        }
        assert_eq!(member_rows(&state, &tenant, channel).await, people);
    }
}

/// The same request gets the same verdict in a channel with an authority as
/// in an ordinary one with the same people in it: accepted in both, or
/// refused in both with the same reason. Across open and private channels,
/// `admin_adds` on and off, the four kinds, and an owner, an admin, a member
/// and an outsider as sender. The accepted ones differ only in what they do
/// (applied, or stored for the authority), which the other tests pin.
/// Mutation: drop the requested role from the put arm's `decide_put_target`
/// call in `membership_request::decide`, or make its remove arm allow
/// everyone → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_request_gets_the_verdict_the_same_event_gets_in_an_ordinary_channel() {
    let state = with_flag(&state().await, true);
    let tenant = community(&state, "request-differential").await;
    let mut compared = 0;
    for visibility in ["open", "private"] {
        for admin_adds in [false, true] {
            for kind in [9000_u16, 9001, 9021, 9022] {
                for actor_role in ["owner", "admin", "member", "outsider"] {
                    let people: Vec<Keys> = (0..7).map(|_| Keys::generate()).collect();
                    let [owner, admin, member, outsider, other, newcomer, co_owner] =
                        <[Keys; 7]>::try_from(people).expect("seven keys");
                    let actor = match actor_role {
                        "owner" => &owner,
                        "admin" => &admin,
                        "member" => &member,
                        _ => &outsider,
                    };
                    let vis = ["visibility", visibility];
                    let mut tags: Vec<&[&str]> = vec![&vis];
                    if admin_adds {
                        tags.push(&["admin_adds", "true"]);
                    }

                    // The ordinary channel, built by its creator.
                    let ordinary = create_channel(&state, &tenant, &owner, &tags).await;
                    for (key, role) in [
                        (&admin, "admin"),
                        (&member, "member"),
                        (&other, "member"),
                        (&co_owner, "owner"),
                    ] {
                        send(
                            &state,
                            &tenant,
                            &owner,
                            9000,
                            ordinary,
                            &[&["p", &hex(key), role]],
                        )
                        .await
                        .expect("seed the ordinary channel");
                    }

                    // The channel with an authority, listing the same people.
                    let authority = Keys::generate();
                    let named = hex(&authority);
                    let authority_tag = ["membership_authority", named.as_str()];
                    let mut sealed_tags = tags.clone();
                    sealed_tags.push(&authority_tag);
                    let creator = Keys::generate();
                    let channel = create_channel(&state, &tenant, &creator, &sealed_tags).await;
                    let sealed = Sealed {
                        authority,
                        creator,
                        channel,
                    };
                    publish_list(
                        &state,
                        &tenant,
                        &sealed,
                        now(),
                        &[
                            (&owner, "owner"),
                            (&admin, "admin"),
                            (&member, "member"),
                            (&other, "member"),
                            (&co_owner, "owner"),
                        ],
                    )
                    .await;

                    // A put asks for `admin`: only an owner or admin may grant it.
                    let put = ["p", &hex(&newcomer), "admin"];
                    let remove = ["p", &hex(&other)];
                    let extra: Vec<&[&str]> = match kind {
                        9000 => vec![&put],
                        9001 => vec![&remove],
                        _ => vec![],
                    };
                    let verdict = |result: Result<String, String>| match result {
                        Ok(_) => "accepted".to_owned(),
                        Err(reason) => reason,
                    };
                    let ordinary_verdict =
                        verdict(send(&state, &tenant, actor, kind, ordinary, &extra).await);
                    let sealed_verdict =
                        verdict(send(&state, &tenant, actor, kind, sealed.channel, &extra).await);
                    // The one named difference: the spec lists a leave by
                    // someone already off the list among the requests that
                    // change nothing and get an `OK`, where an ordinary
                    // channel refuses it (`decide`'s leave arm).
                    let ordinary_verdict = if kind == 9022
                        && actor_role == "outsider"
                        && ordinary_verdict.contains("not an active member")
                    {
                        "accepted".to_owned()
                    } else {
                        ordinary_verdict
                    };
                    assert_eq!(
                        sealed_verdict, ordinary_verdict,
                        "{visibility} admin_adds={admin_adds} kind {kind} by {actor_role}"
                    );
                    compared += 1;
                }
            }
        }
    }
    assert_eq!(compared, 64);
}

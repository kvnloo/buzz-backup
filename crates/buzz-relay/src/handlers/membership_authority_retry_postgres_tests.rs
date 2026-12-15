//! Postgres-backed tests for a retry of an accepted authority change whose
//! `OK` was lost (NIP-MA): the list is already accepted, so its resend is the
//! duplicate it is, though its signer is no longer the channel's authority.

use nostr::Keys;

use super::group_state_postgres_tests::{community, state};
use super::membership_authority_list_postgres_tests::{
    list, list_signed, naming, now, ordinary_of, publish_message, sealed,
};
use super::membership_authority_postgres_tests::{refused_with, with_flag};

/// A handoff whose `OK` was lost, and an upgrade naming another key whose `OK`
/// was lost, are answered `duplicate:` when their signer sends them again, and
/// change nothing, though the signer is no longer the channel's authority (and
/// the owner who upgraded never was). A different list by the outgoing
/// authority, or by the upgrading owner, is still refused as a stranger's.
/// Mutation: drop the kept-list arm of `list_channel` → the resend is refused
/// `restricted: relay-only kind` → RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_resent_handoff_or_upgrade_gets_the_duplicate_answer() {
    let state = with_flag(&state().await, true);
    let tenant = community(&state, "authority-retry-after-change").await;
    let t = now();

    // A handoff from the channel's authority to another key.
    let handed = sealed(&state, &tenant).await;
    let (owner, next) = (Keys::generate(), Keys::generate());
    let hex = |k: &Keys| k.public_key().to_hex();
    let first = list(&tenant, &handed, t - 100, &[(&hex(&owner), "owner")]);
    publish_message(&state, &tenant, &handed.authority, first)
        .await
        .expect("first list");
    let handoff = list_signed(
        &tenant,
        &handed,
        &handed.authority,
        t - 90,
        &[(&hex(&owner), "owner")],
        naming(&hex(&next)),
    );
    let answer = publish_message(&state, &tenant, &handed.authority, handoff.clone()).await;
    assert!(
        answer
            .as_deref()
            .is_ok_and(|message| message != "duplicate:"),
        "{answer:?}"
    );
    let again = publish_message(&state, &tenant, &handed.authority, handoff).await;
    assert_eq!(again.as_deref(), Ok("duplicate:"), "the resent handoff");
    // Another list from the key that handed off is a stranger's now.
    let later = list(&tenant, &handed, t - 80, &[(&hex(&owner), "owner")]);
    refused_with(
        publish_message(&state, &tenant, &handed.authority, later)
            .await
            .map(drop),
        "relay-only kind",
    );

    // An owner's upgrade of an ordinary channel naming a service key.
    let upgraded = ordinary_of(&state, &tenant).await;
    let service = Keys::generate();
    let upgrade = list_signed(
        &tenant,
        &upgraded,
        &upgraded.creator,
        now() + 100,
        &[(&hex(&upgraded.creator), "owner")],
        naming(&hex(&service)),
    );
    let answer = publish_message(&state, &tenant, &upgraded.creator, upgrade.clone()).await;
    assert!(
        answer
            .as_deref()
            .is_ok_and(|message| message != "duplicate:"),
        "{answer:?}"
    );
    let again = publish_message(&state, &tenant, &upgraded.creator, upgrade).await;
    assert_eq!(again.as_deref(), Ok("duplicate:"), "the resent upgrade");
    let other = list(
        &tenant,
        &upgraded,
        now() + 200,
        &[(&hex(&upgraded.creator), "owner")],
    );
    refused_with(
        publish_message(&state, &tenant, &upgraded.creator, other)
            .await
            .map(drop),
        "relay-only kind",
    );
}

/// An upgrade gives a channel an authority as a create does, so with the flag
/// on it is refused while the community has a kind:39000 without the
/// `community` tag, and accepted once the repair has run. A handoff, and an
/// ordinary list of a channel that already has an authority, are not held up.
/// The wait is decided after the signer's standing, so a member who is no owner
/// and a stranger get their usual refusals, not the repair message.
/// Mutation: drop the `MetadataNotRepaired` arm from `apply_authority_list` →
/// the owner's refusal goes RED; decide it at the routing step, before the
/// signer's standing → the member and stranger rows go RED; make it apply to a
/// handoff → the handoff goes RED.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn an_upgrade_waits_for_the_metadata_repair_and_a_handoff_does_not() {
    let state = with_flag(&state().await, true);
    let tenant = community(&state, "authority-upgrade-repair").await;
    let hex = |k: &Keys| k.public_key().to_hex();
    let t = now();

    // A channel that already has an authority, and one an owner will upgrade.
    let held = sealed(&state, &tenant).await;
    let owner = Keys::generate();
    publish_message(
        &state,
        &tenant,
        &held.authority,
        list(&tenant, &held, t - 100, &[(&hex(&owner), "owner")]),
    )
    .await
    .expect("first list");
    let upgraded = ordinary_of(&state, &tenant).await;
    let service = Keys::generate();
    let upgrade = |at: u64| {
        list_signed(
            &tenant,
            &upgraded,
            &upgraded.creator,
            at,
            &[(&hex(&upgraded.creator), "owner")],
            naming(&hex(&service)),
        )
    };

    // A kind:39000 written without the tag, as an older replica would.
    let stale = ordinary_of(&state, &tenant).await;
    sqlx::query(
        "UPDATE events SET tags = COALESCE((SELECT jsonb_agg(tag) \
                                            FROM jsonb_array_elements(tags) tag \
                                            WHERE tag->>0 <> 'community'), '[]'::jsonb) \
         WHERE community_id = $1 AND channel_id = $2 AND kind = 39000",
    )
    .bind(tenant.community().as_uuid())
    .bind(stale.channel)
    .execute(state.db.pool())
    .await
    .expect("strip the tag");

    let refused = publish_message(&state, &tenant, &upgraded.creator, upgrade(now() + 100)).await;
    assert!(
        refused
            .as_ref()
            .is_err_and(|message| message.contains("repair")),
        "{refused:?}"
    );
    // Only an owner is told about the wait: a member who is no owner and a
    // stranger get the answers they always got, repair or not.
    let member = Keys::generate();
    publish_message(
        &state,
        &tenant,
        &upgraded.creator,
        super::membership_request_postgres_tests::signed(
            &upgraded.creator,
            9000,
            upgraded.channel,
            &[&["p", &hex(&member)]],
        ),
    )
    .await
    .expect("the owner adds a member");
    let stranger = Keys::generate();
    for (who, expected) in [(&member, "only an owner"), (&stranger, "relay-only kind")] {
        let by = list_signed(
            &tenant,
            &upgraded,
            who,
            now() + 150,
            &[(&hex(&upgraded.creator), "owner")],
            naming(&hex(&service)),
        );
        let message = publish_message(&state, &tenant, who, by)
            .await
            .expect_err("refused");
        assert!(
            message.contains(expected) && !message.contains("repair"),
            "{message:?} should be {expected:?}"
        );
    }
    // A handoff of a channel that has an authority is no new authority channel.
    let handoff = list_signed(
        &tenant,
        &held,
        &held.authority,
        t - 90,
        &[(&hex(&owner), "owner")],
        naming(&hex(&Keys::generate())),
    );
    publish_message(&state, &tenant, &held.authority, handoff)
        .await
        .expect("a handoff is not held up");

    let summary =
        crate::handlers::discovery_repair::reconcile_untagged_channel_metadata_paged(&state, 100)
            .await
            .expect("repair");
    assert!(summary.repaired >= 1 && summary.failed == 0, "{summary:?}");
    publish_message(&state, &tenant, &upgraded.creator, upgrade(now() + 200))
        .await
        .expect("accepted once the repair has run");
}

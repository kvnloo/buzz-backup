//! Membership requests (NIP-MA): a kind:9000, 9001, 9021 or 9022 in a channel
//! with a membership authority is stored for the authority to decide, never
//! applied.
//!
//! The checks are the ones the same event meets in any channel, by the same
//! functions ([`channel_authz::decide_put_target`],
//! [`channel_authz::decide_remove_target`], [`channel_authz::decide_self_join`]),
//! with two differences the spec names. A kind:9000 or kind:9001 that names
//! several people is refused whole if any one of them is refused, and every
//! person is judged against the current list, not against the people the
//! request itself adds before them. A request that would change nothing gets
//! its `OK` and is not stored.
//!
//! The decision runs once, under the channel's locks, in
//! [`buzz_db::Db::store_membership_request`]; everything that needs a read
//! (agents' add policies and delegation, who owns an agent) is read first and handed to it.

use std::collections::HashMap;
use std::sync::Arc;

use buzz_core::channel::MemberRole;
use buzz_core::kind::{KIND_NIP29_JOIN_REQUEST, KIND_NIP29_PUT_USER, KIND_NIP29_REMOVE_USER};
use buzz_core::membership_authority::decision::request_targets;
use buzz_core::{StoredEvent, TenantContext};
use buzz_db::channel::{ChannelJoinRole, ChannelRecord};
use buzz_db::membership_authority_requests::{LockedChannel, RequestVerdict, RequestWrite};
use buzz_db::Scope;
use nostr::Event;

use super::channel_authz::{self, PutChannel, RemoveTarget, SelfJoin};
use super::ingest::IngestError;
use super::side_effects::{put_user_targets, PutUserReport};
use crate::state::AppState;

/// The `OK` message of a stored request. A client must read it as "stored",
/// not "applied".
pub(crate) const PENDING: &str = "pending: stored for the channel's membership authority to decide";

/// Refusal for a key that already has the most pending requests the channel
/// allows.
const TOO_MANY_PENDING: &str = "rate-limited: too many pending requests in this channel";

/// Refusal when the roster changed under the request between the relay's reads
/// and its write, and a check that needed a read can't be made again.
const CHANGED: &str = "the channel's members changed while the request was checked; send it again";

/// How an accepted request ended.
pub(crate) enum Outcome {
    /// Stored as pending, or already stored (`inserted` is false).
    Pending {
        stored: Box<StoredEvent>,
        inserted: bool,
    },
    /// It would change nothing: answered, not stored.
    NoOp,
}

/// Store `event`, a request in `channel`, for the authority to decide.
pub(crate) async fn store(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    event: &Event,
    channel: &ChannelRecord,
) -> Result<Outcome, IngestError> {
    let kind = u32::from(event.kind.as_u16());
    let actor = event.pubkey.to_bytes().to_vec();
    let rejected = |reason: String| IngestError::Rejected(format!("invalid: {reason}"));
    let internal = |error: buzz_db::DbError| {
        IngestError::Internal(format!(
            "error: membership request failed: {}",
            error.kind()
        ))
    };
    let group = super::groups::is_group(&channel.channel_type);

    // The people the request names: the set a decision on it will be checked
    // against, from the one parser both use, each with the role a kind:9000
    // asks for. (A kind:9000's own parser reads only the roles.)
    let keys = request_targets(event).map_err(|e| rejected(e.to_string()))?;
    let roles: HashMap<Vec<u8>, Option<MemberRole>> = if kind == KIND_NIP29_PUT_USER {
        put_user_targets(event)
            .map_err(|e| rejected(e.to_string()))?
            .into_iter()
            .map(|target| (target.pubkey, target.role))
            .collect()
    } else {
        HashMap::new()
    };
    let targets: Vec<(Vec<u8>, Option<MemberRole>)> = keys
        .iter()
        .map(|key| {
            let role = roles.get(key.as_slice()).copied().flatten();
            (key.to_vec(), role)
        })
        .collect();

    // Reads the decision needs, made before the locks: the agent add policy
    // and delegation refusals of the people a kind:9000 names, and for a
    // group everyone's agent owner.
    let keys: Vec<Vec<u8>> = if matches!(kind, KIND_NIP29_PUT_USER | KIND_NIP29_JOIN_REQUEST) {
        targets.iter().map(|(key, _)| key.clone()).collect()
    } else {
        Vec::new()
    };
    let invite_refusals = state
        .db
        .channel_invite_refusals(Scope::Home(tenant.community()), &keys, &actor)
        .await
        .map_err(internal)?;
    let policies = if group {
        state
            .db
            .get_agent_channel_policies(Scope::Home(tenant.community()), &keys)
            .await
            .map_err(internal)?
    } else {
        HashMap::new()
    };
    // A removal by someone who is not an owner or admin needs to know whether
    // they own the agent they are removing.
    let mut agent_owner: HashMap<Vec<u8>, bool> = HashMap::new();
    if kind == KIND_NIP29_REMOVE_USER {
        let roster = state
            .db
            .get_members_for_event_write(Scope::Channel(tenant.community(), channel.id))
            .await
            .map_err(internal)?;
        for (key, _) in &targets {
            if matches!(
                channel_authz::decide_remove_target(&roster, &actor, key),
                Ok(RemoveTarget::CheckAgentOwner)
            ) {
                let owns = super::side_effects::has_agent_removal_authority(
                    state,
                    tenant.community(),
                    key,
                    &actor,
                )
                .await
                .map_err(|_| IngestError::Internal("error: membership request failed".into()))?;
                agent_owner.insert(key.clone(), owns);
            }
        }
    }

    let cap = state.config.membership_authority_max_pending_per_key;
    let write = state
        .db
        .store_membership_request(
            Scope::Channel(tenant.community(), channel.id),
            event,
            cap,
            move |locked| {
                decide(
                    kind,
                    &actor,
                    &targets,
                    &policies,
                    &invite_refusals,
                    &agent_owner,
                    locked,
                )
            },
        )
        .await
        .map_err(internal)?;
    match write {
        RequestWrite::Stored(stored) => Ok(Outcome::Pending {
            stored,
            inserted: true,
        }),
        RequestWrite::Duplicate(stored) => Ok(Outcome::Pending {
            stored,
            inserted: false,
        }),
        RequestWrite::NoOp => Ok(Outcome::NoOp),
        RequestWrite::Refused(reason) => Err(rejected(reason)),
        RequestWrite::Capped => Err(IngestError::Rejected(TOO_MANY_PENDING.into())),
        RequestWrite::NotAuthorityChannel => {
            Err(IngestError::Rejected("invalid: channel not found".into()))
        }
        RequestWrite::Archived => Err(IngestError::Rejected("invalid: channel is archived".into())),
    }
}

/// The checks of one request against the channel as it stands under the
/// locks. `Err` is the reason it is refused.
fn decide(
    kind: u32,
    actor: &[u8],
    targets: &[(Vec<u8>, Option<MemberRole>)],
    policies: &HashMap<Vec<u8>, (String, Option<Vec<u8>>)>,
    invite_refusals: &HashMap<Vec<u8>, &'static str>,
    agent_owner: &HashMap<Vec<u8>, bool>,
    locked: &LockedChannel,
) -> Result<RequestVerdict, String> {
    let members = &locked.roster;
    let channel = &locked.channel;
    let active = |key: &[u8]| members.iter().find(|member| member.pubkey == key);
    // A group's people-only rule reads the target's recorded agent owner.
    let group_owner = |key: &[u8]| policies.get(key).and_then(|(_, owner)| owner.as_deref());
    let refusal = |key: &[u8]| invite_refusals.get(key).copied();
    let put_channel = PutChannel {
        visibility: &channel.visibility,
        join_role: ChannelJoinRole::parse_fail_closed(&channel.join_role),
        admin_adds: channel.admin_adds,
        group: super::groups::is_group(&channel.channel_type),
    };
    match kind {
        KIND_NIP29_JOIN_REQUEST => {
            match channel_authz::decide_self_join(
                &channel.visibility,
                channel.archived_at.is_some(),
                channel.admin_adds,
                active(actor).is_some(),
            )
            .map_err(|refusal| refusal.to_string())?
            {
                // The ordinary join gives an active member the same answer
                // and changes nothing.
                SelfJoin::AlreadyMember => Ok(RequestVerdict::NoOp),
                SelfJoin::May => {
                    channel_authz::decide_put_target(
                        &put_channel,
                        members,
                        actor,
                        actor,
                        None,
                        group_owner(actor),
                        refusal(actor),
                    )?;
                    Ok(RequestVerdict::Store)
                }
            }
        }
        KIND_NIP29_PUT_USER => {
            let mut report = PutUserReport::default();
            let mut changes = false;
            let mut refused = Vec::new();
            for (key, requested) in targets {
                match channel_authz::decide_put_target(
                    &put_channel,
                    members,
                    actor,
                    key,
                    *requested,
                    group_owner(key),
                    refusal(key),
                ) {
                    Ok(role) => {
                        changes |= active(key).is_none_or(|member| member.role != role.as_str());
                    }
                    Err(reason) => {
                        report.reject(key, reason.clone());
                        refused.push(reason);
                    }
                }
            }
            // Refused whole when any one person is, with the bare reason for
            // a request that names one.
            match (refused.as_slice(), targets.len()) {
                ([], _) => Ok(if changes {
                    RequestVerdict::Store
                } else {
                    RequestVerdict::NoOp
                }),
                ([reason], 1) => Err(reason.clone()),
                _ => Err(report.message()),
            }
        }
        KIND_NIP29_REMOVE_USER => {
            let mut report = PutUserReport::default();
            let mut refused = Vec::new();
            for (key, _) in targets {
                let reason = match channel_authz::decide_remove_target(members, actor, key) {
                    Ok(RemoveTarget::Allow) => continue,
                    Ok(RemoveTarget::CheckAgentOwner) => match agent_owner.get(key) {
                        Some(true) => continue,
                        Some(false) => {
                            channel_authz::ChannelAuthzError::ActorNotAuthorized.to_string()
                        }
                        None => CHANGED.to_owned(),
                    },
                    Err(denied) => denied.to_string(),
                };
                report.reject(key, reason.clone());
                refused.push(reason);
            }
            match (refused.as_slice(), targets.len()) {
                ([], _) => {}
                ([reason], 1) => return Err(reason.clone()),
                _ => return Err(report.message()),
            }
            // Everyone it names is already off the list: nothing to decide.
            Ok(if targets.iter().all(|(key, _)| active(key).is_none()) {
                RequestVerdict::NoOp
            } else {
                RequestVerdict::Store
            })
        }
        _ => {
            // A leave, which only the person themselves can send.
            if active(actor).is_none() {
                return Ok(RequestVerdict::NoOp);
            }
            channel_authz::decide_remove_target(members, actor, actor)
                .map_err(|denied| denied.to_string())?;
            Ok(RequestVerdict::Store)
        }
    }
}

//! `buzz members` and `buzz requests`: a channel with a membership authority
//! (NIP-MA, `docs/nips/NIP-MA.md`).
//!
//! In such a channel one key, the authority, signs the member list
//! (kind:39002). `members publish` signs that list, hands the channel to
//! another key or back to the relay, or, signed by an owner of a channel
//! without an authority, gives it one (`--upgrade`). Joins, adds, removals and
//! leaves are stored as requests; `requests list` shows the pending ones and
//! `requests decide` publishes the authority's answer (kind:9023).
//!
//! The CLI has no switch of its own: a relay without the feature refuses these
//! events, and `channels create --membership-authority` checks the relay's
//! NIP-11 first.

use std::collections::{BTreeMap, BTreeSet};

use buzz_core::kind::{KIND_NIP29_GROUP_MEMBERS, KIND_NIP29_GROUP_METADATA};
use buzz_core::membership_authority::decision::{request_targets, REQUEST_KINDS, REQUEST_MARKER};
use buzz_core::membership_authority::{
    COMMUNITY_TAG, MAX_FUTURE_SKEW_SECS, MEMBERSHIP_AUTHORITY_TAG, NIP11_EXTENSION,
};
use buzz_sdk::{ChannelKind, MemberRole, NextAuthority, RequestVerdict};
use serde_json::Value;
use uuid::Uuid;

use crate::client::{normalize_write_response, BuzzClient};
use crate::error::CliError;
use crate::validate::{parse_event_id, parse_uuid, sdk_err, validate_hex64};

/// Most kind:39002 events `members publish` reads to find the channel's
/// newest list. An open channel serves every list it keeps (the current one,
/// handoff and upgrade lists), which is a handful.
const MAX_LISTS_READ: u32 = 100;

/// Default and largest `requests list --limit`.
const MAX_REQUESTS_READ: u32 = 500;

/// What the channel's relay-signed kind:39000 says about it. Discovery only:
/// the relay signs it, so it is what the relay will check a list against, not
/// proof of who the authority is.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ChannelFacts {
    /// The first `t` tag.
    pub(crate) channel_type: Option<String>,
    /// The `P` tag: the channel's creator.
    pub(crate) creator: Option<String>,
    /// The `community` tag. A relay that supports NIP-MA puts it on every
    /// channel's kind:39000; an older relay only on a channel with an
    /// authority.
    pub(crate) community: Option<String>,
    /// The `membership_authority` tag.
    pub(crate) authority: Option<String>,
    /// Whether the channel is private (the `["private"]` tag).
    pub(crate) private: bool,
    /// The event's signer: for a kind:39000, the relay's key.
    pub(crate) signer: Option<String>,
}

impl ChannelFacts {
    /// Read a kind:39000 (or a kind:39002, which carries the same `t`, `P`
    /// and `community`).
    pub(crate) fn from_event(event: &Value) -> Self {
        let mut facts = Self {
            signer: event
                .get("pubkey")
                .and_then(Value::as_str)
                .map(str::to_owned),
            ..Self::default()
        };
        for tag in tags_of(event) {
            let value = tag.get(1).and_then(Value::as_str).map(str::to_owned);
            match tag.first().and_then(Value::as_str) {
                Some("t") if facts.channel_type.is_none() => facts.channel_type = value,
                Some("P") => facts.creator = value,
                Some(COMMUNITY_TAG) => facts.community = community_value(tag),
                Some(MEMBERSHIP_AUTHORITY_TAG) => facts.authority = value,
                Some("private") => facts.private = true,
                _ => {}
            }
        }
        facts
    }
}

/// The value of a `community` tag in NIP-GG's format: exactly
/// `["community", <UUID>]`, the UUID lowercase and hyphenated. Any other
/// shape counts as no tag.
pub(crate) fn community_value(tag: &[Value]) -> Option<String> {
    let [_, value] = tag else { return None };
    let value = value.as_str()?;
    let uuid = value.parse::<Uuid>().ok()?;
    (uuid.hyphenated().to_string() == value).then(|| value.to_owned())
}

fn tags_of(event: &Value) -> impl Iterator<Item = &Vec<Value>> {
    event
        .get("tags")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_array)
}

fn events_of(raw: &str) -> Result<Vec<Value>, CliError> {
    serde_json::from_str(raw)
        .map_err(|e| CliError::Other(format!("failed to parse query response: {e}")))
}

/// Print a write's normalized `{event_id, accepted, message}`, or fail with it
/// when the relay answered `accepted: false`. A `pending:` answer is accepted,
/// and the message says the event was stored, not applied.
fn finish_write(resp: &str) -> Result<(), CliError> {
    let refused = serde_json::from_str::<Value>(resp)
        .ok()
        .and_then(|v| v.get("accepted").and_then(Value::as_bool))
        == Some(false);
    let resp = normalize_write_response(resp);
    if refused {
        return Err(CliError::Relay {
            status: 400,
            body: resp,
        });
    }
    println!("{resp}");
    Ok(())
}

/// The channel's kind:39000, when this identity may read it. In a private
/// channel with a membership authority its authority and creator may, members
/// or not. Read from the writer, so a channel created a moment ago is there.
async fn read_metadata(
    client: &BuzzClient,
    channel: Uuid,
) -> Result<Option<ChannelFacts>, CliError> {
    let raw = client
        .query(&serde_json::json!({
            "kinds": [KIND_NIP29_GROUP_METADATA],
            "#d": [channel.to_string()],
            "limit": 1,
            "consistency": "strong"
        }))
        .await?;
    Ok(events_of(&raw)?.first().map(ChannelFacts::from_event))
}

// ── channels create --membership-authority ─────────────────────────────────

/// Refuse to create an authority channel on a relay that does not advertise
/// NIP-MA: it would ignore the tag and create an ordinary channel.
pub(crate) async fn require_support(client: &BuzzClient) -> Result<(), CliError> {
    if super::channels::relay_supports(client, NIP11_EXTENSION).await? {
        Ok(())
    } else {
        Err(CliError::Other(format!(
            "this relay does not support membership authorities (missing \"{NIP11_EXTENSION}\" in supported_extensions); it would ignore --membership-authority and create an ordinary channel"
        )))
    }
}

/// After a create was accepted: the channel's kind:39000 must name
/// `authority`, or the channel isn't protected (NIP-MA, "Support"). The
/// creator may read it, open or private, member or not.
pub(crate) async fn confirm_created(
    client: &BuzzClient,
    channel: Uuid,
    authority: &str,
) -> Result<(), CliError> {
    match read_metadata(client, channel).await? {
        Some(facts) if facts.authority.as_deref() == Some(authority) => Ok(()),
        Some(facts) => Err(CliError::Other(format!(
            "channel {channel} was created, but its kind:39000 names membership authority {:?}, not {authority}; the channel is not protected",
            facts.authority
        ))),
        None => Err(CliError::Other(format!(
            "channel {channel} was created, but its kind:39000 can't be read, so nothing confirms it has membership authority {authority}; treat the channel as not protected"
        ))),
    }
}

// ── members publish ────────────────────────────────────────────────────────

/// The `members publish` flags, after clap.
pub struct PublishArgs {
    pub channel: String,
    pub owner: Vec<String>,
    pub admin: Vec<String>,
    pub member: Vec<String>,
    pub guest: Vec<String>,
    pub bot: Vec<String>,
    pub writer: Vec<String>,
    pub from_current: bool,
    pub remove: Vec<String>,
    pub valid_until: String,
    pub hand_off: Option<String>,
    pub upgrade: Option<String>,
    pub community: Option<String>,
    pub channel_type: Option<String>,
    pub creator: Option<String>,
}

/// A lowercase 64-char hex key, or a usage error naming `flag`.
fn key_arg(flag: &str, value: &str) -> Result<String, CliError> {
    validate_hex64(value).map_err(|_| {
        CliError::Usage(format!(
            "{flag} must be a 64-character hex pubkey (got: {value})"
        ))
    })?;
    Ok(value.to_ascii_lowercase())
}

/// `--hand-off`: a key or `none`.
pub(crate) fn parse_hand_off(value: &str) -> Result<NextAuthority, CliError> {
    if value == "none" {
        Ok(NextAuthority::Relay)
    } else {
        Ok(NextAuthority::Key(key_arg("--hand-off", value)?))
    }
}

fn created_at_of(event: &Value) -> u64 {
    event.get("created_at").and_then(Value::as_u64).unwrap_or(0)
}

/// The newest list in `lists` by NIP-01 ordering: later `created_at`, then
/// the lower id.
pub(crate) fn newest_list(lists: &[Value]) -> Option<&Value> {
    lists.iter().max_by(|a, b| {
        let id = |e: &Value| e.get("id").and_then(Value::as_str).unwrap_or("").to_owned();
        created_at_of(a)
            .cmp(&created_at_of(b))
            .then_with(|| id(b).cmp(&id(a)))
    })
}

/// The members a list names. Relay-signed and authority-signed lists both use
/// `["p", <key>, "", <role>]`.
pub(crate) fn list_members(list: &Value) -> BTreeMap<String, MemberRole> {
    let mut members = BTreeMap::new();
    for tag in tags_of(list) {
        if tag.first().and_then(Value::as_str) != Some("p") {
            continue;
        }
        let (Some(key), Some(role)) = (
            tag.get(1).and_then(Value::as_str),
            tag.get(3)
                .and_then(Value::as_str)
                .and_then(|role| role.parse::<MemberRole>().ok()),
        ) else {
            continue;
        };
        members.insert(key.to_ascii_lowercase(), role);
    }
    members
}

/// The one value several sources give for `what`, or none; refused when two
/// of them disagree, since the relay would refuse the list.
pub(crate) fn agree(
    what: &str,
    sources: &[(&str, Option<String>)],
) -> Result<Option<String>, CliError> {
    let mut found: Option<(&str, &String)> = None;
    for (source, value) in sources {
        let Some(value) = value else { continue };
        match found {
            Some((first, seen)) if seen != value => {
                return Err(CliError::Usage(format!(
                    "the channel's {what} is {seen} by {first} but {value} by {source}"
                )))
            }
            Some(_) => {}
            None => found = Some((source, value)),
        }
    }
    Ok(found.map(|(_, value)| value.clone()))
}

/// The list to publish: `base` (the current list, with `--from-current`),
/// minus `remove`, then every key in a role flag at that role. A key named in
/// two role flags, or both removed and given a role, is refused.
pub(crate) fn merge_members(
    base: BTreeMap<String, MemberRole>,
    remove: &[String],
    roles: &[(MemberRole, &[String])],
) -> Result<BTreeMap<String, MemberRole>, CliError> {
    let mut members = base;
    let mut removed = BTreeSet::new();
    for key in remove {
        let key = key_arg("--remove", key)?;
        members.remove(&key);
        removed.insert(key);
    }
    let mut named = BTreeSet::new();
    for (role, keys) in roles {
        let flag = format!("--{}", role.as_str());
        for key in keys.iter() {
            let key = key_arg(&flag, key)?;
            if removed.contains(&key) {
                return Err(CliError::Usage(format!(
                    "{key} is both removed and given a role"
                )));
            }
            if !named.insert(key.clone()) {
                return Err(CliError::Usage(format!(
                    "{key} is given more than one role"
                )));
            }
            members.insert(key, *role);
        }
    }
    if members.is_empty() {
        return Err(CliError::Usage(
            "a member list needs at least one member: pass --owner (and others), or --from-current"
                .into(),
        ));
    }
    if !members.values().any(|role| *role == MemberRole::Owner) {
        return Err(CliError::Usage(
            "a member list must name at least one owner (--owner)".into(),
        ));
    }
    Ok(members)
}

/// The `created_at` for a new list: now, or one second after the newest list
/// the channel has, so that two lists published in the same second still
/// order. The relay refuses a list more than ten minutes ahead of its clock.
pub(crate) fn list_created_at(now: u64, newest: Option<u64>) -> Result<u64, CliError> {
    let at = newest.map_or(now, |newest| now.max(newest.saturating_add(1)));
    if at > now.saturating_add(MAX_FUTURE_SKEW_SECS) {
        return Err(CliError::Other(format!(
            "the channel's newest member list is dated {}, more than ten minutes ahead of this clock ({now}); check the clock",
            at - 1
        )));
    }
    Ok(at)
}

/// Longest an upgrade waits for the clock to reach the `created_at` it needs.
const MAX_UPGRADE_WAIT_SECS: u64 = 3;

/// How long an upgrade dated `created_at` waits so that it isn't dated ahead
/// of the clock, or `None` to send it now. Readers take requests older than
/// the most recent upgrade list as applied before it (NIP-MA, "Upgrade"), so
/// an upgrade dated ahead would hide requests sent just after it. A gap
/// longer than [`MAX_UPGRADE_WAIT_SECS`] (a newest list from a fast clock) is
/// not waited out.
pub(crate) fn upgrade_wait(created_at: u64, now: u64) -> Option<u64> {
    let gap = created_at.checked_sub(now).filter(|gap| *gap > 0)?;
    (gap <= MAX_UPGRADE_WAIT_SECS).then_some(gap)
}

/// The channel type a list's `t` tag carries.
fn channel_kind(value: Option<&str>) -> Result<ChannelKind, CliError> {
    match value {
        Some("stream") => Ok(ChannelKind::Stream),
        Some("forum") => Ok(ChannelKind::Forum),
        Some("group") => Ok(ChannelKind::Group),
        other => Err(CliError::Usage(format!(
            "only a stream, forum or group can have a membership authority (channel type: {other:?})"
        ))),
    }
}

/// The community the list carries when the kind:39000 has no `community`
/// tag, which only an older relay leaves off an ordinary channel's: the
/// community the relay's NIP-11 names.
async fn relay_community(client: &BuzzClient) -> Result<String, CliError> {
    let raw = client.get_public("/info").await?;
    let info: Value = serde_json::from_str(&raw)
        .map_err(|e| CliError::Other(format!("invalid NIP-11 response: {e}")))?;
    info_community(&info)
        .map(|community| community.to_string())
        .ok_or_else(|| {
            CliError::Usage("the relay names no community; pass --community <uuid>".into())
        })
}

/// The community UUID a relay's NIP-11 document names, from the descriptors
/// that carry one.
pub(crate) fn info_community(info: &Value) -> Option<Uuid> {
    [
        "read_state_snapshot",
        "membership_snapshot",
        "membership_public",
    ]
    .iter()
    .find_map(|name| {
        info.get(name)?
            .get("community_id")?
            .as_str()?
            .parse::<Uuid>()
            .ok()
    })
}

pub async fn cmd_publish(client: &BuzzClient, args: PublishArgs) -> Result<(), CliError> {
    let channel = parse_uuid(&args.channel)?;
    let now = super::users::now_secs();
    let valid_until = super::users::parse_future_time("--valid-until", &args.valid_until, now)?;
    let hand_off = args.hand_off.as_deref().map(parse_hand_off).transpose()?;
    let upgrade = args
        .upgrade
        .as_deref()
        .map(|key| key_arg("--upgrade", key))
        .transpose()?;
    let me = client.public_key().to_hex();

    let creator_flag = args
        .creator
        .as_deref()
        .map(|key| key_arg("--creator", key))
        .transpose()?;
    let community_flag = args
        .community
        .as_deref()
        .map(|value| parse_uuid(value).map(|uuid| uuid.to_string()))
        .transpose()?;
    let overrides_all =
        args.channel_type.is_some() && creator_flag.is_some() && community_flag.is_some();

    // The authority always reads it, and an owner is a member. A creator
    // that is its own authority does too; the creator alone reads a private
    // channel's only until the authority's first list, and then falls back
    // to that list.
    let metadata = read_metadata(client, channel).await?;
    if metadata.is_none() && upgrade.is_some() {
        return Err(CliError::NotFound(format!("channel {channel} not found")));
    }
    if let Some(metadata) = &metadata {
        match (&upgrade, metadata.authority.as_deref()) {
            (Some(_), Some(current)) => {
                return Err(CliError::Usage(format!(
                    "channel {channel} already has membership authority {current}; only a channel without one can be upgraded"
                )))
            }
            (None, None) => {
                return Err(CliError::Usage(format!(
                    "channel {channel} has no membership authority; an owner gives it one with --upgrade <key>"
                )))
            }
            (None, Some(current)) if current != me => {
                return Err(CliError::Usage(format!(
                    "channel {channel}'s membership authority is {current}, not this identity ({me})"
                )))
            }
            _ => {}
        }
    }

    // The lists the new one is built from and dated after: read from the
    // writer, since a replica that lags a list this identity just published
    // would hand back an older roster, which the new list would then restore
    // with a newer date over the change.
    let raw = client
        .query(&serde_json::json!({
            "kinds": [KIND_NIP29_GROUP_MEMBERS],
            "#d": [channel.to_string()],
            "limit": MAX_LISTS_READ,
            "consistency": "strong"
        }))
        .await?;
    let lists = events_of(&raw)?;
    let newest = newest_list(&lists);
    if metadata.is_none() && newest.is_none() && !overrides_all {
        return Err(CliError::NotFound(format!(
            "channel {channel} not found: this identity reads neither its kind:39000 nor a member list (give --type, --creator and --community to publish without them)"
        )));
    }
    // What the relay checks the list against is its kind:39000, which the
    // channel's lists repeat. The flags override them, but one that disagrees
    // would only get the list refused.
    let metadata = metadata.unwrap_or_default();
    let from_list = newest.map(ChannelFacts::from_event).unwrap_or_default();
    let missing = |what: &str, flag: &str| {
        CliError::Other(format!(
            "channel {channel}'s kind:39000 and member list have no {what}; pass {flag}"
        ))
    };
    let channel_type = agree(
        "type",
        &[
            ("--type", args.channel_type.clone()),
            ("its kind:39000", metadata.channel_type.clone()),
            ("its newest list", from_list.channel_type.clone()),
        ],
    )?
    .ok_or_else(|| missing("type", "--type"))?;
    let channel_type = channel_kind(Some(&channel_type))?;
    let creator = agree(
        "creator",
        &[
            ("--creator", creator_flag),
            ("its kind:39000", metadata.creator.clone()),
            ("its newest list", from_list.creator.clone()),
        ],
    )?
    .ok_or_else(|| missing("P tag", "--creator"))?;
    let community = match agree(
        "community",
        &[
            ("--community", community_flag),
            ("its kind:39000", metadata.community.clone()),
            ("its newest list", from_list.community.clone()),
        ],
    )? {
        Some(community) => community,
        None => relay_community(client).await?,
    };
    let community = parse_uuid(&community)?;

    let base = match (newest, args.from_current) {
        (Some(list), true) => list_members(list),
        (None, true) => {
            return Err(CliError::Usage(format!(
                "channel {channel} has no member list to start from; name the members without --from-current"
            )))
        }
        (_, false) => BTreeMap::new(),
    };
    let members = merge_members(
        base,
        &args.remove,
        &[
            (MemberRole::Owner, &args.owner),
            (MemberRole::Admin, &args.admin),
            (MemberRole::Member, &args.member),
            (MemberRole::Guest, &args.guest),
            (MemberRole::Bot, &args.bot),
            (MemberRole::Writer, &args.writer),
        ],
    )?;
    let mut created_at = list_created_at(now, newest.map(created_at_of))?;
    if upgrade.is_some() {
        if let Some(wait) = upgrade_wait(created_at, now) {
            tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
            created_at = created_at.max(super::users::now_secs());
        }
    }

    let pairs: Vec<(&str, MemberRole)> = members
        .iter()
        .map(|(key, role)| (key.as_str(), *role))
        .collect();
    let list = buzz_sdk::MemberList {
        channel_id: channel,
        community,
        channel_type,
        creator: &creator,
        valid_until: Some(valid_until),
        members: &pairs,
    };
    let builder = match &upgrade {
        Some(authority) => buzz_sdk::build_upgrade_list(&list, authority),
        None => buzz_sdk::build_member_list(&list, &me, hand_off.as_ref()),
    }
    .map_err(sdk_err)?
    .custom_created_at(nostr::Timestamp::from(created_at));
    let event = client.sign_event(builder).await?;
    let resp = client.submit_event(event).await?;
    finish_write(&resp)
}

// ── requests ───────────────────────────────────────────────────────────────

/// One pending request as `requests list` prints it.
#[derive(Debug, serde::Serialize, PartialEq, Eq)]
pub(crate) struct PendingRequest {
    request_id: String,
    kind: u64,
    /// `add` (9000), `remove` (9001), `join` (9021) or `leave` (9022).
    action: &'static str,
    /// The requester.
    pubkey: String,
    /// The people a decision must give a verdict, in request order.
    targets: Vec<String>,
    /// The role a kind:9000 asks for. The role a person gets is whatever the
    /// authority's list says.
    role: Option<String>,
    content: String,
    created_at: u64,
    /// Whether the relay itself reports this request as pending: true only
    /// when this identity reads the channel's requests through the relay's
    /// pending-only scope for its authority. False means only that no
    /// decision this identity can read settles it; in a channel that was
    /// upgraded it may be an event the relay applied before the upgrade,
    /// which isn't a request.
    pending_confirmed: bool,
}

fn action_of(kind: u64) -> &'static str {
    match kind {
        9000 => "add",
        9001 => "remove",
        9021 => "join",
        9022 => "leave",
        _ => "unknown",
    }
}

/// Whether `me` reads `channel`'s requests only through the relay's scope for
/// its authority, which serves pending requests and nothing else: it is the
/// authority of a private channel whose current list doesn't name it. Anyone
/// who reads the channel (a member, or anyone in an open channel) reads its
/// events as they are, and an applied event from before an upgrade looks just
/// like a request.
pub(crate) fn reads_only_pending(
    me: &str,
    metadata: &ChannelFacts,
    members: &BTreeMap<String, MemberRole>,
) -> bool {
    metadata.authority.as_deref() == Some(me) && metadata.private && !members.contains_key(me)
}

/// Who signs a channel's lists at a point in its history, as far as its
/// served lists show.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Era {
    /// Before the first list this reader sees.
    Unknown,
    /// The relay signs the lists: the channel has no authority.
    Relay,
    /// This key is the authority.
    Authority(String),
}

/// The `created_at` of the most recent upgrade list among `lists`: a list
/// naming a key as authority, signed by a key that wasn't the authority then
/// (NIP-MA, "Upgrade"). The lists are walked oldest first; `relay` is the
/// relay's key, whose lists mean the channel had no authority.
///
/// A list from its own signer that names that signer, seen first, is taken as
/// a creator-authority's routine list rather than an upgrade: a channel
/// created with that authority may hold pending requests from before its
/// first list, and hiding them would be worse than showing events from before
/// a creator's upgrade of itself.
pub(crate) fn last_upgrade_at(lists: &[Value], relay: Option<&str>) -> Option<u64> {
    let mut ordered: Vec<&Value> = lists.iter().collect();
    // Oldest first: the reverse of NIP-01's newest-first order.
    ordered.sort_by(|a, b| {
        let id = |e: &Value| e.get("id").and_then(Value::as_str).unwrap_or("").to_owned();
        created_at_of(a)
            .cmp(&created_at_of(b))
            .then_with(|| id(b).cmp(&id(a)))
    });
    let mut era = Era::Unknown;
    let mut upgrade_at = None;
    for list in ordered {
        let signer = list.get("pubkey").and_then(Value::as_str).unwrap_or("");
        if relay == Some(signer) {
            era = Era::Relay;
            continue;
        }
        let named = tags_of(list)
            .find(|tag| tag.first().and_then(Value::as_str) == Some(MEMBERSHIP_AUTHORITY_TAG))
            .and_then(|tag| tag.get(1).and_then(Value::as_str));
        era = match (&era, named) {
            (Era::Authority(current), Some("none")) if current == signer => Era::Relay,
            (Era::Authority(current), Some(next)) if current == signer => {
                Era::Authority(next.to_owned())
            }
            (Era::Authority(current), None) if current == signer => era.clone(),
            (Era::Unknown, Some(next)) if next == signer => Era::Authority(next.to_owned()),
            (Era::Unknown, None) => Era::Authority(signer.to_owned()),
            (_, Some(next)) if next != "none" => {
                upgrade_at = Some(created_at_of(list));
                Era::Authority(next.to_owned())
            }
            _ => era.clone(),
        };
    }
    upgrade_at
}

/// The requests among `requests` that no decision in `decisions` names and
/// that are no older than `since` (the most recent upgrade list), oldest
/// first. Events whose targets can't be read are skipped: the relay
/// never stores such a request.
pub(crate) fn pending_requests(
    requests: &[Value],
    decisions: &[Value],
    pending_confirmed: bool,
    since: Option<u64>,
) -> Vec<PendingRequest> {
    let decided: BTreeSet<&str> = decisions
        .iter()
        .flat_map(tags_of)
        .filter(|tag| {
            tag.first().and_then(Value::as_str) == Some("e")
                && tag.get(3).and_then(Value::as_str) == Some(REQUEST_MARKER)
        })
        .filter_map(|tag| tag.get(1).and_then(Value::as_str))
        .collect();
    let mut pending: Vec<PendingRequest> = requests
        .iter()
        .filter_map(|value| {
            let event: nostr::Event = serde_json::from_value(value.clone()).ok()?;
            let id = event.id.to_hex();
            if decided.contains(id.as_str())
                || since.is_some_and(|since| event.created_at.as_secs() < since)
            {
                return None;
            }
            let targets = request_targets(&event).ok()?;
            let kind = u64::from(event.kind.as_u16());
            let role = event
                .tags
                .iter()
                .find(|tag| tag.as_slice().first().map(String::as_str) == Some("role"))
                .and_then(|tag| tag.as_slice().get(1).cloned());
            Some(PendingRequest {
                request_id: id,
                kind,
                action: action_of(kind),
                pubkey: event.pubkey.to_hex(),
                targets: targets.iter().map(hex::encode).collect(),
                role,
                content: event.content.clone(),
                created_at: event.created_at.as_secs(),
                pending_confirmed,
            })
        })
        .collect();
    pending.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then_with(|| a.request_id.cmp(&b.request_id))
    });
    pending.dedup_by(|a, b| a.request_id == b.request_id);
    pending
}

pub async fn cmd_list_requests(
    client: &BuzzClient,
    channel: &str,
    limit: Option<u32>,
) -> Result<(), CliError> {
    let channel = parse_uuid(channel)?;
    let limit = limit
        .unwrap_or(MAX_REQUESTS_READ)
        .clamp(1, MAX_REQUESTS_READ);
    let h = channel.to_string();
    let requests = client
        .query(&serde_json::json!({"kinds": REQUEST_KINDS, "#h": [h], "limit": limit}))
        .await?;
    let decisions = client
        .query(&serde_json::json!({
            "kinds": [buzz_core::kind::KIND_NIP29_REQUEST_DECISION],
            "#h": [h],
            "limit": limit
        }))
        .await?;
    let metadata = authority_channel(client, channel).await?;
    let lists = client
        .query(&serde_json::json!({
            "kinds": [KIND_NIP29_GROUP_MEMBERS],
            "#d": [h],
            "limit": MAX_LISTS_READ
        }))
        .await?;
    let lists = events_of(&lists)?;
    let members = newest_list(&lists).map(list_members).unwrap_or_default();
    let confirmed = reads_only_pending(&client.public_key().to_hex(), &metadata, &members);
    // The relay's pending set needs no guess. Otherwise, as NIP-MA suggests,
    // a request older than the most recent upgrade list was applied before
    // the upgrade and isn't one.
    let since = if confirmed {
        None
    } else {
        last_upgrade_at(&lists, metadata.signer.as_deref())
    };
    let pending = pending_requests(
        &events_of(&requests)?,
        &events_of(&decisions)?,
        confirmed,
        since,
    );
    if !confirmed && !pending.is_empty() {
        eprintln!(
            "note: this identity reads channel {channel}'s events directly, so the relay doesn't say which requests are pending; each entry (pending_confirmed: false) is a request no decision you can read names, newer than the channel's most recent upgrade list. That is a best effort: the relay refuses a decision on anything that isn't pending."
        );
    }
    let out = serde_json::to_string(&pending)
        .map_err(|e| CliError::Other(format!("serializing requests: {e}")))?;
    println!("{out}");
    Ok(())
}

/// The kind:39000 of `channel`, which must name a membership authority:
/// a channel without one has no requests, only membership changes the relay
/// applied.
async fn authority_channel(client: &BuzzClient, channel: Uuid) -> Result<ChannelFacts, CliError> {
    let metadata = read_metadata(client, channel)
        .await?
        .ok_or_else(|| CliError::NotFound(format!("channel {channel} not found")))?;
    if metadata.authority.is_none() {
        return Err(CliError::Usage(format!(
            "channel {channel} has no membership authority, so it has no membership requests: the relay applies joins, adds, removals and leaves directly"
        )));
    }
    Ok(metadata)
}

/// The `requests decide` flags, after clap.
pub struct DecideArgs {
    pub request: String,
    pub approve: Vec<String>,
    pub decline: Vec<String>,
    pub approve_all: bool,
    pub decline_all: bool,
    pub list: Option<String>,
    pub reason: Option<String>,
}

/// One verdict per target of the request, from the flags. Every target gets
/// exactly one; a key the request doesn't name is refused, as the relay
/// would.
pub(crate) fn verdicts_for(
    targets: &[String],
    args: &DecideArgs,
) -> Result<Vec<(String, RequestVerdict)>, CliError> {
    let everyone = if args.approve_all {
        Some(RequestVerdict::Approved)
    } else if args.decline_all {
        Some(RequestVerdict::Declined)
    } else {
        None
    };
    if let Some(verdict) = everyone {
        return Ok(targets.iter().map(|key| (key.clone(), verdict)).collect());
    }
    let mut given = BTreeMap::new();
    for (flag, keys, verdict) in [
        ("--approve", &args.approve, RequestVerdict::Approved),
        ("--decline", &args.decline, RequestVerdict::Declined),
    ] {
        for key in keys {
            let key = key_arg(flag, key)?;
            if !targets.contains(&key) {
                return Err(CliError::Usage(format!(
                    "{key} is not named by the request (its targets: {})",
                    targets.join(", ")
                )));
            }
            if given.insert(key.clone(), verdict).is_some() {
                return Err(CliError::Usage(format!("{key} has more than one verdict")));
            }
        }
    }
    let missing: Vec<&str> = targets
        .iter()
        .filter(|key| !given.contains_key(*key))
        .map(String::as_str)
        .collect();
    if !missing.is_empty() {
        return Err(CliError::Usage(format!(
            "every person the request names needs a verdict; missing: {}",
            missing.join(", ")
        )));
    }
    Ok(targets
        .iter()
        .filter_map(|key| given.get(key).map(|verdict| (key.clone(), *verdict)))
        .collect())
}

/// The channel a request was sent in: its single `h` tag.
fn request_channel(event: &nostr::Event) -> Result<Uuid, CliError> {
    let mut channels = event
        .tags
        .iter()
        .filter(|tag| tag.as_slice().first().map(String::as_str) == Some("h"))
        .filter_map(|tag| tag.as_slice().get(1));
    match (channels.next(), channels.next()) {
        (Some(channel), None) => parse_uuid(channel),
        _ => Err(CliError::Other(format!(
            "request {} has no single h tag",
            event.id.to_hex()
        ))),
    }
}

pub async fn cmd_decide(client: &BuzzClient, args: DecideArgs) -> Result<(), CliError> {
    let request_id = parse_event_id(&args.request)?;
    let list = args.list.as_deref().map(parse_event_id).transpose()?;
    // Naming the kinds lets the authority read a pending request in a channel
    // it isn't a member of.
    // From the writer: the decision is built from this request, and a replica
    // may not have it yet, or may still show it pending after it was decided.
    let raw = client
        .query(&serde_json::json!({
            "ids": [request_id.to_hex()],
            "kinds": REQUEST_KINDS,
            "limit": 1,
            "consistency": "strong"
        }))
        .await?;
    let request: nostr::Event = events_of(&raw)?
        .into_iter()
        .next()
        .and_then(|value| serde_json::from_value(value).ok())
        .ok_or_else(|| {
            CliError::NotFound(format!(
                "request {} not found: it is not a membership request this identity can read, or it is no longer pending",
                request_id.to_hex()
            ))
        })?;
    let channel = request_channel(&request)?;
    let metadata = authority_channel(client, channel).await?;
    let me = client.public_key().to_hex();
    if metadata.authority.as_deref() != Some(me.as_str()) {
        return Err(CliError::Usage(format!(
            "channel {channel}'s membership authority is {}, not this identity ({me}); only the authority decides its requests",
            metadata.authority.as_deref().unwrap_or_default()
        )));
    }
    let targets: Vec<String> = request_targets(&request)
        .map_err(|e| CliError::Other(format!("request {}: {e}", request_id.to_hex())))?
        .iter()
        .map(hex::encode)
        .collect();
    let verdicts = verdicts_for(&targets, &args)?;
    let approves = verdicts
        .iter()
        .any(|(_, verdict)| *verdict == RequestVerdict::Approved);
    let list = match (approves, list) {
        (true, Some(list)) => Some(list),
        (true, None) => Some(own_current_list(client, channel).await?),
        (false, Some(_)) => {
            return Err(CliError::Usage(
                "--list is only for a decision that approves someone".into(),
            ))
        }
        (false, None) => None,
    };
    let pairs: Vec<(&str, RequestVerdict)> = verdicts
        .iter()
        .map(|(key, verdict)| (key.as_str(), *verdict))
        .collect();
    let builder = buzz_sdk::build_request_decision(
        channel,
        request_id,
        list,
        &pairs,
        args.reason.as_deref().unwrap_or(""),
    )
    .map_err(sdk_err)?;
    let event = client.sign_event(builder).await?;
    let resp = client.submit_event(event).await?;
    finish_write(&resp)
}

/// The id of this identity's newest member list for `channel`: the list an
/// approval cites when `--list` is not given. The relay checks that it was
/// accepted after the request and carries every approved change. Read from
/// the writer, so a publish followed by a decision sees the list just accepted.
async fn own_current_list(client: &BuzzClient, channel: Uuid) -> Result<nostr::EventId, CliError> {
    let raw = client
        .query(&serde_json::json!({
            "kinds": [KIND_NIP29_GROUP_MEMBERS],
            "authors": [client.public_key().to_hex()],
            "#d": [channel.to_string()],
            "limit": 1,
            "consistency": "strong"
        }))
        .await?;
    events_of(&raw)?
        .first()
        .and_then(|event| event.get("id").and_then(Value::as_str))
        .map(parse_event_id)
        .transpose()?
        .ok_or_else(|| {
            CliError::Usage(format!(
                "an approval cites the list that carries it, and this identity has published none for channel {channel}; run `buzz members publish` first, or pass --list"
            ))
        })
}

pub async fn dispatch_members(cmd: crate::MembersCmd, client: &BuzzClient) -> Result<(), CliError> {
    match cmd {
        crate::MembersCmd::Publish {
            channel,
            owner,
            admin,
            member,
            guest,
            bot,
            writer,
            from_current,
            remove,
            valid_until,
            hand_off,
            upgrade,
            community,
            channel_type,
            creator,
        } => {
            cmd_publish(
                client,
                PublishArgs {
                    channel,
                    owner,
                    admin,
                    member,
                    guest,
                    bot,
                    writer,
                    from_current,
                    remove,
                    valid_until,
                    hand_off,
                    upgrade,
                    community,
                    channel_type,
                    creator,
                },
            )
            .await
        }
    }
}

pub async fn dispatch_requests(
    cmd: crate::RequestsCmd,
    client: &BuzzClient,
) -> Result<(), CliError> {
    match cmd {
        crate::RequestsCmd::List { channel, limit } => {
            cmd_list_requests(client, &channel, limit).await
        }
        crate::RequestsCmd::Decide {
            request,
            approve,
            decline,
            approve_all,
            decline_all,
            list,
            reason,
        } => {
            cmd_decide(
                client,
                DecideArgs {
                    request,
                    approve,
                    decline,
                    approve_all,
                    decline_all,
                    list,
                    reason,
                },
            )
            .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> String {
        format!("{n:02x}").repeat(32)
    }

    #[test]
    fn merge_members_sets_roles_and_removes() {
        let base = BTreeMap::from([
            (key(1), MemberRole::Owner),
            (key(2), MemberRole::Member),
            (key(3), MemberRole::Member),
        ]);
        let admins = [key(2).to_uppercase()];
        let members = [key(4)];
        let merged = merge_members(
            base.clone(),
            &[key(3)],
            &[(MemberRole::Admin, &admins), (MemberRole::Member, &members)],
        )
        .expect("merge");
        assert_eq!(
            merged,
            BTreeMap::from([
                (key(1), MemberRole::Owner),
                (key(2), MemberRole::Admin),
                (key(4), MemberRole::Member),
            ])
        );
        // Removing the only owner leaves a list the relay would refuse.
        assert!(merge_members(base.clone(), &[key(1)], &[]).is_err());
        // One key, two roles.
        let twice = [key(5)];
        assert!(merge_members(
            base.clone(),
            &[],
            &[(MemberRole::Owner, &twice), (MemberRole::Member, &twice)]
        )
        .is_err());
        // Removed and given a role.
        let back = [key(3)];
        assert!(merge_members(base, &[key(3)], &[(MemberRole::Member, &back)]).is_err());
        assert!(merge_members(BTreeMap::new(), &[], &[]).is_err());
        let bad = ["nope".to_string()];
        assert!(merge_members(BTreeMap::new(), &[], &[(MemberRole::Owner, &bad)]).is_err());
    }

    /// Mutation: drop the `+ 1` floor → two lists in one second tie, RED.
    #[test]
    fn list_created_at_orders_after_the_newest_list() {
        assert_eq!(list_created_at(100, None).unwrap(), 100);
        assert_eq!(list_created_at(100, Some(40)).unwrap(), 100);
        assert_eq!(list_created_at(100, Some(100)).unwrap(), 101);
        assert_eq!(list_created_at(100, Some(150)).unwrap(), 151);
        assert!(list_created_at(100, Some(100 + MAX_FUTURE_SKEW_SECS)).is_err());
    }

    /// Mutation: always return None → RED.
    #[test]
    fn an_upgrade_waits_out_a_short_gap_only() {
        assert_eq!(upgrade_wait(100, 100), None);
        assert_eq!(upgrade_wait(90, 100), None);
        assert_eq!(upgrade_wait(101, 100), Some(1));
        assert_eq!(
            upgrade_wait(100 + MAX_UPGRADE_WAIT_SECS, 100),
            Some(MAX_UPGRADE_WAIT_SECS)
        );
        assert_eq!(upgrade_wait(101 + MAX_UPGRADE_WAIT_SECS, 100), None);
    }

    #[test]
    fn newest_list_follows_nip01_ordering() {
        let list = |at: u64, id: &str, member: &str, role: &str| {
            serde_json::json!({"id": id, "created_at": at, "tags": [
                ["d", "x"], ["p", member, "", role], ["p", "short"]
            ]})
        };
        let lists = [
            list(10, "bb", &key(1), "owner"),
            list(20, "cc", &key(2), "owner"),
            list(20, "aa", &key(3), "admin"),
        ];
        let newest = newest_list(&lists).expect("newest");
        assert_eq!(newest["id"], "aa");
        assert_eq!(
            list_members(newest),
            BTreeMap::from([(key(3), MemberRole::Admin)])
        );
        assert!(newest_list(&[]).is_none());
    }

    #[test]
    fn hand_off_takes_a_key_or_none() {
        assert_eq!(parse_hand_off("none").unwrap(), NextAuthority::Relay);
        assert_eq!(
            parse_hand_off(&key(10).to_uppercase()).unwrap(),
            NextAuthority::Key(key(10))
        );
        assert!(parse_hand_off("None").is_err());
        assert!(parse_hand_off("abc").is_err());
    }

    #[test]
    fn info_community_reads_the_nip11_descriptors() {
        let community = Uuid::new_v4();
        let info = serde_json::json!({"read_state_snapshot": {"community_id": community}});
        assert_eq!(info_community(&info), Some(community));
        let info = serde_json::json!({"membership_public": {"community_id": community}});
        assert_eq!(info_community(&info), Some(community));
        assert_eq!(info_community(&serde_json::json!({})), None);
    }

    fn decide(approve: &[String], decline: &[String], all: Option<bool>) -> DecideArgs {
        DecideArgs {
            request: String::new(),
            approve: approve.to_vec(),
            decline: decline.to_vec(),
            approve_all: all == Some(true),
            decline_all: all == Some(false),
            list: None,
            reason: None,
        }
    }

    fn list(signer: &str, at: u64, named: Option<&str>) -> Value {
        let mut tags = vec![serde_json::json!(["d", "x"])];
        if let Some(named) = named {
            tags.push(serde_json::json!(["membership_authority", named]));
        }
        serde_json::json!({"id": format!("{at:064x}"), "pubkey": signer, "created_at": at, "tags": tags})
    }

    /// The most recent upgrade list: one naming a key, signed by a key that
    /// wasn't the authority. Handoffs, routine lists and a creator-authority's
    /// self-named lists aren't upgrades.
    /// Mutation: count a handoff as an upgrade → RED.
    #[test]
    fn last_upgrade_at_finds_the_most_recent_upgrade() {
        let (relay, owner, a, b) = (key(9), key(1), key(2), key(3));
        // Created with authority `a`, which hands off to `b`: no upgrade.
        let created = [
            list(&a, 10, None),
            list(&a, 20, Some(&b)),
            list(&b, 30, None),
        ];
        assert_eq!(last_upgrade_at(&created, Some(&relay)), None);
        // A creator that is its own authority names itself every time.
        let own = [
            list(&owner, 10, Some(&owner)),
            list(&owner, 20, Some(&owner)),
        ];
        assert_eq!(last_upgrade_at(&own, Some(&relay)), None);
        // The relay's list, an owner's upgrade naming `a`, then `a`'s lists.
        let upgraded = [
            list(&relay, 5, None),
            list(&owner, 10, Some(&a)),
            list(&a, 20, None),
        ];
        assert_eq!(last_upgrade_at(&upgraded, Some(&relay)), Some(10));
        // Upgrade, handoff to none, the relay's list, upgrade again.
        let again = [
            list(&owner, 10, Some(&a)),
            list(&a, 20, Some("none")),
            list(&relay, 21, None),
            list(&owner, 30, Some(&owner)),
            list(&owner, 40, Some(&owner)),
        ];
        assert_eq!(last_upgrade_at(&again, Some(&relay)), Some(30));
        // Order comes from created_at, not from the order served.
        let mut shuffled = upgraded.clone();
        shuffled.reverse();
        assert_eq!(last_upgrade_at(&shuffled, Some(&relay)), Some(10));
        assert_eq!(last_upgrade_at(&[], None), None);
    }

    /// NIP-GG's `community` tag: exactly two elements, a lowercase
    /// hyphenated UUID.
    #[test]
    fn community_tag_is_read_in_nip_gg_format() {
        let uuid = Uuid::new_v4().to_string();
        let tag =
            |parts: &[&str]| -> Vec<Value> { parts.iter().map(|p| Value::from(*p)).collect() };
        assert_eq!(
            community_value(&tag(&["community", &uuid])),
            Some(uuid.clone())
        );
        assert_eq!(community_value(&tag(&["community", &uuid, "extra"])), None);
        assert_eq!(
            community_value(&tag(&["community", &uuid.to_uppercase()])),
            None
        );
        assert_eq!(
            community_value(&tag(&["community", &uuid.replace('-', "")])),
            None
        );
        assert_eq!(community_value(&tag(&["community"])), None);
    }

    /// Every target gets exactly one verdict, in request order.
    /// Mutation: drop the missing-target check → RED.
    #[test]
    fn verdicts_cover_the_targets_exactly() {
        let targets = [key(1), key(2)];
        assert_eq!(
            verdicts_for(&targets, &decide(&[key(2)], &[key(1)], None)).unwrap(),
            vec![
                (key(1), RequestVerdict::Declined),
                (key(2), RequestVerdict::Approved)
            ]
        );
        assert_eq!(
            verdicts_for(&targets, &decide(&[], &[], Some(true))).unwrap(),
            vec![
                (key(1), RequestVerdict::Approved),
                (key(2), RequestVerdict::Approved)
            ]
        );
        assert!(verdicts_for(&targets, &decide(&[key(1)], &[], None)).is_err());
        assert!(verdicts_for(&targets, &decide(&[key(1), key(2)], &[key(1)], None)).is_err());
        assert!(verdicts_for(&targets, &decide(&[key(1), key(2), key(3)], &[], None)).is_err());
    }

    fn signed(keys: &nostr::Keys, kind: u16, tags: &[&[&str]]) -> Value {
        let event = nostr::EventBuilder::new(nostr::Kind::Custom(kind), "")
            .tags(
                tags.iter()
                    .map(|tag| nostr::Tag::parse(tag.iter().copied()).expect("tag")),
            )
            .sign_with_keys(keys)
            .expect("sign");
        serde_json::to_value(event).expect("json")
    }

    /// A request a served decision names is settled; the rest are pending,
    /// oldest first, with their targets.
    #[test]
    fn pending_requests_leave_out_decided_ones() {
        let channel = Uuid::new_v4().to_string();
        let joiner = nostr::Keys::generate();
        let adder = nostr::Keys::generate();
        let join = signed(&joiner, 9021, &[&["h", &channel]]);
        let add = signed(
            &adder,
            9000,
            &[
                &["h", &channel],
                &["p", &key(7)],
                &["p", &key(8)],
                &["role", "admin"],
            ],
        );
        let join_id = join["id"].as_str().unwrap().to_owned();
        let decision = serde_json::json!({"tags": [
            ["h", channel], ["e", join_id, "", "request"], ["p", joiner.public_key().to_hex(), "", "declined"]
        ]});
        let pending = pending_requests(&[join.clone(), add.clone()], &[decision], true, None);
        assert!(pending[0].pending_confirmed);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].action, "add");
        assert_eq!(pending[0].targets, vec![key(7), key(8)]);
        assert_eq!(pending[0].role.as_deref(), Some("admin"));
        assert_eq!(pending[0].pubkey, adder.public_key().to_hex());

        let both = pending_requests(&[add.clone(), join.clone()], &[], false, None);
        assert!(both.iter().all(|r| !r.pending_confirmed));
        assert_eq!(both.len(), 2);
        let join_entry = both.iter().find(|r| r.action == "join").expect("join");
        assert_eq!(join_entry.targets, vec![joiner.public_key().to_hex()]);

        // Requests older than the most recent upgrade list were applied.
        let at = |event: &Value| event["created_at"].as_u64().unwrap();
        let newer = at(&add).max(at(&join)) + 1;
        assert!(pending_requests(&[add, join], &[], false, Some(newer)).is_empty());
    }
}

/// The commands against a fake relay: what each one sends, from what it read.
#[cfg(test)]
mod relay_tests {
    use std::sync::{Arc, Mutex};

    use axum::body::Bytes;
    use axum::extract::State;
    use axum::routing::{get, post};
    use axum::Router;
    use nostr::Keys;
    use serde_json::{json, Value};
    use tokio::net::TcpListener;
    use uuid::Uuid;

    use super::*;

    /// What the fake relay serves: its NIP-11, and the events a `/query`
    /// returns for the first kind its first filter names (plus, for
    /// kind:39002 with `authors`, only that author's).
    #[derive(Default)]
    struct Fake {
        info: Value,
        metadata: Vec<Value>,
        lists: Vec<Value>,
        requests: Vec<Value>,
        decisions: Vec<Value>,
        submitted: Vec<Value>,
        /// Every filter a `/query` was sent, in order.
        queries: Vec<Value>,
        /// After a create is submitted, serve a kind:39000 naming this
        /// authority (None: one that names none).
        created_authority: Option<String>,
        /// Serve no kind:39000 after a create, as for a private channel with
        /// an authority, which has no members to read it.
        hide_created: bool,
    }

    type Shared = Arc<Mutex<Fake>>;

    fn tag_value(event: &Value, name: &str) -> Option<String> {
        tags_of(event)
            .find(|tag| tag.first().and_then(Value::as_str) == Some(name))
            .and_then(|tag| tag.get(1).and_then(Value::as_str).map(str::to_owned))
    }

    async fn relay(fake: Fake) -> (String, Shared) {
        let shared: Shared = Arc::new(Mutex::new(fake));
        let app = Router::new()
            .route(
                "/info",
                get(|State(s): State<Shared>| async move {
                    let info = s.lock().unwrap().info.to_string();
                    ([("content-type", "application/nostr+json")], info)
                }),
            )
            .route(
                "/query",
                post(|State(s): State<Shared>, body: Bytes| async move {
                    let filters: Vec<Value> = serde_json::from_slice(&body).expect("filters");
                    let filter = &filters[0];
                    let mut s = s.lock().unwrap();
                    s.queries.push(filter.clone());
                    let kind = filter["kinds"][0].as_u64().unwrap_or(0);
                    let events: Vec<Value> = match kind {
                        39000 => s.metadata.clone(),
                        39002 => s
                            .lists
                            .iter()
                            .filter(|e| {
                                filter["authors"]
                                    .as_array()
                                    .is_none_or(|authors| authors.contains(&e["pubkey"]))
                            })
                            .cloned()
                            .collect(),
                        9023 => s.decisions.clone(),
                        9000 | 9001 | 9021 | 9022 => s.requests.clone(),
                        _ => Vec::new(),
                    };
                    Value::Array(events).to_string()
                }),
            )
            .route(
                "/events",
                post(|State(s): State<Shared>, body: Bytes| async move {
                    let event: Value = serde_json::from_slice(&body).expect("event json");
                    let mut s = s.lock().unwrap();
                    if event["kind"] == 9007 && !s.hide_created {
                        let mut tags =
                            vec![json!(["d", tag_value(&event, "h")]), json!(["t", "stream"])];
                        if let Some(authority) = s.created_authority.clone() {
                            tags.push(json!(["membership_authority", authority]));
                        }
                        s.metadata = vec![json!({"kind": 39000, "tags": tags})];
                    }
                    let id = event["id"].as_str().unwrap_or_default().to_owned();
                    s.submitted.push(event);
                    json!({"event_id": id, "accepted": true, "message": ""}).to_string()
                }),
            )
            .with_state(shared.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{addr}"), shared)
    }

    fn client(url: &str, keys: &Keys) -> BuzzClient {
        BuzzClient::new(
            url.to_owned(),
            crate::credentials::Credentials::from_keys(keys.clone()),
        )
        .unwrap()
    }

    fn tags(event: &Value) -> Vec<Vec<String>> {
        tags_of(event)
            .map(|tag| {
                tag.iter()
                    .map(|v| v.as_str().unwrap_or_default().to_owned())
                    .collect()
            })
            .collect()
    }

    fn strings(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|p| p.to_string()).collect()
    }

    /// Refused before anything is sent on a relay without NIP-MA; with it, the
    /// create names the authority and the kind:39000 is checked. A relay that
    /// ignored the tag fails the command.
    /// Mutation: skip `confirm_created` → the last assertion goes RED.
    #[tokio::test]
    async fn create_names_the_authority_and_checks_the_relay_took_it() {
        let me = Keys::generate();
        let authority = Keys::generate().public_key().to_hex();
        let create = |url: String| {
            let me = me.clone();
            let authority = authority.clone();
            async move {
                super::super::channels::cmd_create_channel(
                    &client(&url, &me),
                    "ops",
                    "stream",
                    "private",
                    None,
                    None,
                    false,
                    false,
                    Some(&authority),
                )
                .await
            }
        };

        let (url, fake) = relay(Fake {
            info: json!({"supported_extensions": ["buzz-admin-adds"]}),
            ..Fake::default()
        })
        .await;
        let err = create(url).await.unwrap_err();
        assert!(err.to_string().contains(NIP11_EXTENSION), "{err}");
        assert!(fake.lock().unwrap().submitted.is_empty(), "nothing is sent");

        let (url, fake) = relay(Fake {
            info: json!({"supported_extensions": [NIP11_EXTENSION]}),
            created_authority: Some(authority.clone()),
            ..Fake::default()
        })
        .await;
        create(url).await.expect("create");
        let sent = fake.lock().unwrap().submitted.clone();
        assert_eq!(sent.len(), 1);
        let sent_tags = tags(&sent[0]);
        assert!(sent_tags.contains(&strings(&["membership_authority", &authority])));
        assert!(!sent_tags.iter().any(|t| t[0] == "p"));

        let (url, _) = relay(Fake {
            info: json!({"supported_extensions": [NIP11_EXTENSION]}),
            created_authority: None,
            ..Fake::default()
        })
        .await;
        let err = create(url).await.unwrap_err();
        assert!(err.to_string().contains("not protected"), "{err}");
    }

    /// The creator reads a private authority channel's kind:39000 too, so a
    /// create whose kind:39000 can't be read is not confirmed: it fails.
    /// Mutation: map an unreadable kind:39000 to Ok → RED.
    #[tokio::test]
    async fn create_fails_when_the_kind_39000_cant_be_read() {
        let me = Keys::generate();
        let authority = Keys::generate().public_key().to_hex();
        let (url, fake) = relay(Fake {
            info: json!({"supported_extensions": [NIP11_EXTENSION]}),
            hide_created: true,
            ..Fake::default()
        })
        .await;
        let err = super::super::channels::cmd_create_channel(
            &client(&url, &me),
            "ops",
            "stream",
            "private",
            None,
            None,
            false,
            false,
            Some(&authority),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("not protected"), "{err}");
        assert_eq!(fake.lock().unwrap().submitted.len(), 1);
    }

    /// A private channel's authority reads its kind:39000 and takes t, P and
    /// community from it before any list exists. The flags override it: one
    /// that disagrees is refused, and all three publish without a readable
    /// kind:39000; fewer don't.
    /// Mutation: drop the kind:39000 as a source for the creator → RED.
    #[tokio::test]
    async fn a_private_channels_authority_reads_the_channel_or_takes_overrides() {
        let me = Keys::generate();
        let my_key = me.public_key().to_hex();
        let creator = Keys::generate().public_key().to_hex();
        let channel = Uuid::new_v4().to_string();
        let community = Uuid::new_v4().to_string();
        let mut private = metadata(&channel, &creator, Some(&my_key), Some(&community));
        private["tags"]
            .as_array_mut()
            .unwrap()
            .push(json!(["private"]));
        let (url, fake) = relay(Fake {
            metadata: vec![private],
            ..Fake::default()
        })
        .await;
        let mut args = publish_args(&channel);
        args.owner = vec![creator.clone()];
        cmd_publish(&client(&url, &me), args)
            .await
            .expect("first list");
        let all = tags(&fake.lock().unwrap().submitted[0]);
        assert!(all.contains(&strings(&["t", "stream"])));
        assert!(all.contains(&strings(&["P", &creator])));
        assert!(all.contains(&strings(&["community", &community])));

        let mut args = publish_args(&channel);
        args.owner = vec![creator.clone()];
        args.channel_type = Some("forum".into());
        let err = cmd_publish(&client(&url, &me), args).await.unwrap_err();
        assert!(err.to_string().contains("type"), "{err}");

        let (url, fake) = relay(Fake::default()).await;
        let mut args = publish_args(&channel);
        args.owner = vec![creator.clone()];
        args.channel_type = Some("forum".into());
        args.creator = Some(creator.clone());
        let err = cmd_publish(&client(&url, &me), args).await.unwrap_err();
        assert!(err.to_string().contains("--community"), "{err}");
        let mut args = publish_args(&channel);
        args.owner = vec![creator.clone()];
        args.channel_type = Some("forum".into());
        args.creator = Some(creator.clone());
        args.community = Some(community.clone());
        cmd_publish(&client(&url, &me), args)
            .await
            .expect("overrides");
        let all = tags(&fake.lock().unwrap().submitted[0]);
        assert!(all.contains(&strings(&["t", "forum"])));
        assert!(all.contains(&strings(&["community", &community])));
    }

    /// The relay's pending-only scope is trusted only for the authority of a
    /// private channel that its list doesn't name.
    #[test]
    fn only_a_non_member_authority_of_a_private_channel_reads_only_pending() {
        let me = "ab".repeat(32);
        let facts = |authority: &str, private| ChannelFacts {
            authority: Some(authority.to_owned()),
            private,
            ..ChannelFacts::default()
        };
        let none = BTreeMap::new();
        let listed = BTreeMap::from([(me.clone(), MemberRole::Member)]);
        assert!(reads_only_pending(&me, &facts(&me, true), &none));
        assert!(!reads_only_pending(&me, &facts(&me, false), &none));
        assert!(!reads_only_pending(&me, &facts(&me, true), &listed));
        assert!(!reads_only_pending(
            &me,
            &facts(&"cd".repeat(32), true),
            &none
        ));
        assert!(!reads_only_pending(&me, &ChannelFacts::default(), &none));
    }

    fn metadata(
        channel: &str,
        creator: &str,
        authority: Option<&str>,
        community: Option<&str>,
    ) -> Value {
        let mut tags = vec![
            json!(["d", channel]),
            json!(["t", "stream"]),
            json!(["t", "some-label"]),
            json!(["P", creator]),
        ];
        if let Some(authority) = authority {
            tags.push(json!(["membership_authority", authority]));
        }
        if let Some(community) = community {
            tags.push(json!(["community", community]));
        }
        json!({"kind": 39000, "tags": tags})
    }

    fn publish_args(channel: &str) -> PublishArgs {
        PublishArgs {
            channel: channel.to_owned(),
            owner: Vec::new(),
            admin: Vec::new(),
            member: Vec::new(),
            guest: Vec::new(),
            bot: Vec::new(),
            writer: Vec::new(),
            from_current: false,
            remove: Vec::new(),
            valid_until: "1d".into(),
            hand_off: None,
            upgrade: None,
            community: None,
            channel_type: None,
            creator: None,
        }
    }

    /// A creator-authority's list from the current one: the channel's t, P and
    /// community, the creator's own key named as authority, the members merged,
    /// and dated after the newest list.
    /// Mutation: take `t` from the last t tag (a label) → RED.
    #[tokio::test]
    async fn publish_builds_the_list_from_the_channel_and_the_current_list() {
        let me = Keys::generate();
        let my_key = me.public_key().to_hex();
        let (kept, dropped, added) = (
            Keys::generate().public_key().to_hex(),
            Keys::generate().public_key().to_hex(),
            Keys::generate().public_key().to_hex(),
        );
        let channel = Uuid::new_v4().to_string();
        let community = Uuid::new_v4().to_string();
        let future = super::super::users::now_secs() + 60;
        let current = json!({"id": "00", "pubkey": my_key, "kind": 39002, "created_at": future, "tags": [
            ["d", channel], ["p", my_key, "", "owner"], ["p", kept, "", "member"], ["p", dropped, "", "member"]
        ]});
        let (url, fake) = relay(Fake {
            metadata: vec![metadata(&channel, &my_key, Some(&my_key), Some(&community))],
            lists: vec![current],
            ..Fake::default()
        })
        .await;
        let mut args = publish_args(&channel);
        args.from_current = true;
        args.remove = vec![dropped.clone()];
        args.admin = vec![added.clone()];
        cmd_publish(&client(&url, &me), args)
            .await
            .expect("publish");

        let sent = fake.lock().unwrap().submitted.clone();
        assert_eq!(sent.len(), 1);
        let list = &sent[0];
        assert_eq!(list["kind"], 39002);
        assert_eq!(list["created_at"].as_u64(), Some(future + 1));
        let all = tags(list);
        assert_eq!(all[0], strings(&["d", &channel]));
        assert_eq!(all[1], strings(&["t", "stream"]));
        assert_eq!(all[2], strings(&["P", &my_key]));
        assert_eq!(all[3], strings(&["community", &community]));
        assert_eq!(all[4][0], "valid_until");
        assert_eq!(all[5], strings(&["membership_authority", &my_key]));
        let members: BTreeSet<Vec<String>> = all.into_iter().filter(|t| t[0] == "p").collect();
        assert_eq!(
            members,
            BTreeSet::from([
                strings(&["p", &my_key, "", "owner"]),
                strings(&["p", &kept, "", "member"]),
                strings(&["p", &added, "", "admin"]),
            ])
        );
    }

    /// An owner's upgrade copies the community from the ordinary channel's
    /// kind:39000 and names the new authority; from an older relay, whose
    /// kind:39000 has no community tag, it takes NIP-11's. A plain publish to a
    /// channel whose authority is someone else is refused.
    #[tokio::test]
    async fn upgrade_names_the_authority_and_others_lists_are_refused() {
        let me = Keys::generate();
        let my_key = me.public_key().to_hex();
        let service = Keys::generate().public_key().to_hex();
        let channel = Uuid::new_v4().to_string();
        let community = Uuid::new_v4();
        let tagged = Uuid::new_v4().to_string();
        let (url, fake) = relay(Fake {
            info: json!({"read_state_snapshot": {"community_id": community}}),
            metadata: vec![metadata(&channel, &my_key, None, Some(&tagged))],
            ..Fake::default()
        })
        .await;
        let mut args = publish_args(&channel);
        args.owner = vec![my_key.clone()];
        args.upgrade = Some(service.clone());
        cmd_publish(&client(&url, &me), args)
            .await
            .expect("upgrade");
        let all = tags(&fake.lock().unwrap().submitted[0]);
        assert!(all.contains(&strings(&["community", &tagged])));
        assert!(all.contains(&strings(&["membership_authority", &service])));

        let (url, fake) = relay(Fake {
            info: json!({"read_state_snapshot": {"community_id": community}}),
            metadata: vec![metadata(&channel, &my_key, None, None)],
            ..Fake::default()
        })
        .await;
        let mut args = publish_args(&channel);
        args.owner = vec![my_key.clone()];
        args.upgrade = Some(service.clone());
        cmd_publish(&client(&url, &me), args)
            .await
            .expect("upgrade on an older relay");
        let all = tags(&fake.lock().unwrap().submitted[0]);
        assert!(all.contains(&strings(&["community", &community.to_string()])));

        // No authority and no --upgrade: refused before signing.
        let mut args = publish_args(&channel);
        args.owner = vec![my_key.clone()];
        assert!(cmd_publish(&client(&url, &me), args).await.is_err());

        let (url, fake) = relay(Fake {
            metadata: vec![metadata(
                &channel,
                &my_key,
                Some(&service),
                Some(&community.to_string()),
            )],
            ..Fake::default()
        })
        .await;
        let mut args = publish_args(&channel);
        args.owner = vec![my_key];
        let err = cmd_publish(&client(&url, &me), args).await.unwrap_err();
        assert!(err.to_string().contains("not this identity"), "{err}");
        assert!(fake.lock().unwrap().submitted.is_empty());
    }

    /// An approval cites this identity's newest list for the request's
    /// channel; a decline cites none.
    #[tokio::test]
    async fn decide_cites_the_authoritys_own_list() {
        let me = Keys::generate();
        let joiner = Keys::generate();
        let channel = Uuid::new_v4().to_string();
        let request = tests_signed(&joiner, 9021, &[&["h", &channel]]);
        let request_id = request["id"].as_str().unwrap().to_owned();
        let mine = json!({"id": "ab".repeat(32), "pubkey": me.public_key().to_hex(), "kind": 39002, "created_at": 1, "tags": []});
        let other = json!({"id": "cd".repeat(32), "pubkey": joiner.public_key().to_hex(), "kind": 39002, "created_at": 2, "tags": []});
        let my_key = me.public_key().to_hex();
        let (url, fake) = relay(Fake {
            metadata: vec![metadata(&channel, &my_key, Some(&my_key), None)],
            requests: vec![request],
            lists: vec![other, mine],
            ..Fake::default()
        })
        .await;
        let args = |all| DecideArgs {
            request: request_id.clone(),
            approve: Vec::new(),
            decline: Vec::new(),
            approve_all: all,
            decline_all: !all,
            list: None,
            reason: Some("ok".into()),
        };
        cmd_decide(&client(&url, &me), args(true))
            .await
            .expect("approve");
        cmd_decide(&client(&url, &me), args(false))
            .await
            .expect("decline");
        let sent = fake.lock().unwrap().submitted.clone();
        let joiner_key = joiner.public_key().to_hex();
        assert_eq!(
            tags(&sent[0]),
            vec![
                strings(&["h", &channel]),
                strings(&["e", &request_id, "", "request"]),
                strings(&["e", &"ab".repeat(32), "", "list"]),
                strings(&["p", &joiner_key, "", "approved"]),
            ]
        );
        assert_eq!(sent[0]["content"], "ok");
        assert_eq!(
            tags(&sent[1]),
            vec![
                strings(&["h", &channel]),
                strings(&["e", &request_id, "", "request"]),
                strings(&["p", &joiner_key, "", "declined"]),
            ]
        );
    }

    /// Every read that a write is built from asks the writer (`consistency:
    /// strong`), so a replica that lags a just-accepted list can't hand back a
    /// stale roster to re-sign with a newer date, or a request already decided:
    /// the metadata and the lists of a publish (`--from-current`), and the
    /// request, the channel's metadata and the authority's own list of a
    /// decision. The listing a person reads (`requests list`) is a display read
    /// and stays eligible for a replica.
    /// Mutation: drop `consistency` from the lists read in `cmd_publish`, the
    /// request read in `cmd_decide` or the list read in `own_current_list` →
    /// the matching assertion goes RED.
    #[tokio::test]
    async fn the_reads_a_write_is_built_from_ask_the_writer() {
        let me = Keys::generate();
        let my_key = me.public_key().to_hex();
        let joiner = Keys::generate();
        let channel = Uuid::new_v4().to_string();
        let community = Uuid::new_v4().to_string();
        let request = tests_signed(&joiner, 9021, &[&["h", &channel]]);
        let request_id = request["id"].as_str().unwrap().to_owned();
        let current = json!({"id": "ab".repeat(32), "pubkey": my_key, "kind": 39002,
            "created_at": super::super::users::now_secs() + 60,
            "tags": [["d", channel], ["p", my_key, "", "owner"]]});
        let (url, fake) = relay(Fake {
            metadata: vec![metadata(&channel, &my_key, Some(&my_key), Some(&community))],
            lists: vec![current],
            requests: vec![request],
            ..Fake::default()
        })
        .await;
        let strong = |fake: &Shared| {
            let queries = std::mem::take(&mut fake.lock().unwrap().queries);
            assert!(!queries.is_empty());
            queries
                .iter()
                .map(|f| f.get("consistency").and_then(Value::as_str) == Some("strong"))
                .collect::<Vec<_>>()
        };

        let mut args = publish_args(&channel);
        args.from_current = true;
        cmd_publish(&client(&url, &me), args)
            .await
            .expect("publish");
        assert!(
            strong(&fake).iter().all(|strong| *strong),
            "publish reads the writer"
        );

        let approve = DecideArgs {
            request: request_id.clone(),
            approve: Vec::new(),
            decline: Vec::new(),
            approve_all: true,
            decline_all: false,
            list: None,
            reason: None,
        };
        cmd_decide(&client(&url, &me), approve)
            .await
            .expect("decide");
        assert!(
            strong(&fake).iter().all(|strong| *strong),
            "a decision reads the writer"
        );

        // The display listing is not write-influencing.
        cmd_list_requests(&client(&url, &me), &channel, None)
            .await
            .expect("list");
        let listing = strong(&fake);
        assert!(
            listing.iter().any(|strong| !strong),
            "the listing stays eligible for a replica"
        );
    }

    /// Requests exist only in a channel with an authority, and only the
    /// authority decides them: both refused before anything is sent.
    #[tokio::test]
    async fn requests_need_an_authority_channel() {
        let me = Keys::generate();
        let joiner = Keys::generate();
        let channel = Uuid::new_v4().to_string();
        let creator = Keys::generate().public_key().to_hex();
        let request = tests_signed(&joiner, 9021, &[&["h", &channel]]);
        let request_id = request["id"].as_str().unwrap().to_owned();
        let decide = || DecideArgs {
            request: request_id.clone(),
            approve: Vec::new(),
            decline: Vec::new(),
            approve_all: false,
            decline_all: true,
            list: None,
            reason: None,
        };
        let (url, fake) = relay(Fake {
            metadata: vec![metadata(&channel, &creator, None, None)],
            requests: vec![request.clone()],
            ..Fake::default()
        })
        .await;
        let err = cmd_list_requests(&client(&url, &me), &channel, None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no membership authority"), "{err}");
        let err = cmd_decide(&client(&url, &me), decide()).await.unwrap_err();
        assert!(err.to_string().contains("no membership authority"), "{err}");

        let (url, _) = relay(Fake {
            metadata: vec![metadata(&channel, &creator, Some(&creator), None)],
            requests: vec![request],
            ..Fake::default()
        })
        .await;
        let err = cmd_decide(&client(&url, &me), decide()).await.unwrap_err();
        assert!(err.to_string().contains("not this identity"), "{err}");
        assert!(fake.lock().unwrap().submitted.is_empty());
    }

    /// The creator of a private channel reads its kind:39000 only until the
    /// authority's first list; a creator-authority then takes t, P and
    /// community from its newest list.
    /// Mutation: drop the newest list as a source → RED.
    #[tokio::test]
    async fn publish_falls_back_to_the_newest_list() {
        let me = Keys::generate();
        let my_key = me.public_key().to_hex();
        let channel = Uuid::new_v4().to_string();
        let community = Uuid::new_v4().to_string();
        let current = json!({"id": "00", "pubkey": my_key, "kind": 39002, "created_at": 1, "tags": [
            ["d", channel], ["t", "group"], ["P", my_key], ["community", community],
            ["membership_authority", my_key], ["p", my_key, "", "owner"]
        ]});
        let (url, fake) = relay(Fake {
            lists: vec![current],
            ..Fake::default()
        })
        .await;
        let mut args = publish_args(&channel);
        args.from_current = true;
        cmd_publish(&client(&url, &me), args)
            .await
            .expect("publish");
        let all = tags(&fake.lock().unwrap().submitted[0]);
        assert_eq!(all[1], strings(&["t", "group"]));
        assert_eq!(all[2], strings(&["P", &my_key]));
        assert_eq!(all[3], strings(&["community", &community]));
        assert!(all.contains(&strings(&["membership_authority", &my_key])));
    }

    fn tests_signed(keys: &Keys, kind: u16, tags: &[&[&str]]) -> Value {
        let event = nostr::EventBuilder::new(nostr::Kind::Custom(kind), "")
            .tags(
                tags.iter()
                    .map(|tag| nostr::Tag::parse(tag.iter().copied()).expect("tag")),
            )
            .sign_with_keys(keys)
            .expect("sign");
        serde_json::to_value(event).expect("json")
    }
}

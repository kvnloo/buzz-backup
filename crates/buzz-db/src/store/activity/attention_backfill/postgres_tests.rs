//! PostgreSQL conformance tests for `activity.thread_attention.v1`:
//! bounded batches, durable checkpoint resume, fixed upper bound, community
//! deletion admission/deferral, `thread_heads` invalidation, and validation.

use std::num::NonZeroU32;
use std::time::Duration;

use buzz_core::CommunityId;
use chrono::{DateTime, Utc};
use nostr::{Event, EventBuilder, Keys, Kind, Tag, Timestamp};
use sqlx::{PgPool, Row as _};
use uuid::Uuid;

use super::{ThreadAttentionBackfill, THREAD_ATTENTION_BACKFILL_ID};
use crate::channel::{ChannelType, ChannelVisibility};
use crate::event::ThreadMetadataParams;
use crate::store::backfill::{
    Audited, Backfill, BackfillRecord, BackfillState, BackfillStore, BatchOutcome, Claim, Control,
    Disposition, ExecutionLimits, OperatorRequest, RetryPolicy, ValidationOutcome,
};
use crate::{Db, Scope};

fn limits() -> ExecutionLimits {
    ExecutionLimits {
        lease: Duration::from_secs(120),
        batch_timeout: Duration::from_secs(30),
        lock_timeout: Duration::from_secs(5),
        validation_timeout: Duration::from_secs(30),
        retry: RetryPolicy {
            max_attempts: 3,
            initial_backoff: Duration::ZERO,
            max_backoff: Duration::ZERO,
        },
    }
}

async fn scratch(prefix: &str) -> (PgPool, crate::test_support::ScratchDb, Db, BackfillStore) {
    let (pool, scratch) =
        crate::test_support::ScratchDb::migrated(&crate::test_support::database_url(), prefix)
            .await;
    let db = Db::from_pool(pool.clone());
    let store = db.backfill_store();
    (pool, scratch, db, store)
}

async fn record(store: &BackfillStore, def: &ThreadAttentionBackfill) -> BackfillRecord {
    store
        .get(Backfill::id(def))
        .await
        .expect("read backfill row")
        .expect("registered")
}

fn op() -> OperatorRequest {
    OperatorRequest {
        request_id: Uuid::new_v4(),
        actor: [9; 32],
    }
}

fn fresh<T: std::fmt::Debug>(audited: Audited<T>) -> T {
    match audited {
        Audited::Fresh(outcome) => outcome,
        other => panic!("expected fresh outcome, got {other:?}"),
    }
}

async fn start_and_claim(store: &BackfillStore, def: &ThreadAttentionBackfill) -> Claim {
    store
        .register(Backfill::id(def), "test")
        .await
        .expect("register");
    let control = fresh(store.start(def, &limits(), &op()).await.expect("start"));
    assert!(matches!(control, Control::Applied(_)), "{control:?}");
    claim(store, def, "worker-a").await
}

async fn claim(store: &BackfillStore, def: &ThreadAttentionBackfill, owner: &str) -> Claim {
    store
        .claim(&[Backfill::id(def).clone()], owner, limits().lease)
        .await
        .expect("claim")
        .expect("claimable")
}

async fn run_all_batches(
    store: &BackfillStore,
    def: &ThreadAttentionBackfill,
    claim: &Claim,
) -> Vec<BatchOutcome> {
    let mut out = Vec::new();
    loop {
        let outcome = store
            .run_batch(def, claim, &limits())
            .await
            .expect("run batch");
        out.push(outcome);
        if !matches!(outcome, BatchOutcome::Advanced { .. }) {
            return out;
        }
    }
}

async fn create_community_and_channel(db: &Db, author: &Keys) -> (CommunityId, Uuid) {
    let community = db
        .ensure_configured_community(
            Scope::Fleet,
            &format!("attn-bf-{}.example", Uuid::new_v4().simple()),
        )
        .await
        .expect("create community")
        .id;
    let channel = db
        .create_channel(
            Scope::Home(community),
            &format!("ch-{}", Uuid::new_v4().simple()),
            ChannelType::Stream,
            ChannelVisibility::Open,
            None,
            &author.public_key().to_bytes(),
            None,
        )
        .await
        .expect("create channel")
        .id;
    (community, channel)
}

#[allow(clippy::too_many_arguments)]
async fn insert_message(
    db: &Db,
    community: CommunityId,
    channel: Uuid,
    author: &Keys,
    content: &str,
    created_at_secs: u64,
    root: Option<&Event>,
    quiet: bool,
) -> Event {
    let mut builder = EventBuilder::new(Kind::Custom(9), content)
        .custom_created_at(Timestamp::from_secs(created_at_secs))
        .tag(Tag::parse(["h", &channel.to_string()]).expect("h tag"));
    if let Some(root) = root {
        builder = builder.tag(Tag::parse(["e", &root.id.to_hex(), "", "reply"]).expect("e tag"));
    }
    if quiet {
        builder = builder.tag(Tag::parse(["audience", "agents"]).expect("audience tag"));
    }
    let event = builder.sign_with_keys(author).expect("sign");
    let event_created_at =
        DateTime::from_timestamp(event.created_at.as_secs() as i64, 0).expect("event ts");
    let meta = root.map(|r| ThreadMetadataParams {
        event_id: event.id.as_bytes(),
        event_created_at,
        channel_id: channel,
        parent_event_id: Some(r.id.as_bytes()),
        parent_event_created_at: DateTime::from_timestamp(r.created_at.as_secs() as i64, 0),
        root_event_id: Some(r.id.as_bytes()),
        root_event_created_at: DateTime::from_timestamp(r.created_at.as_secs() as i64, 0),
        depth: 1,
        broadcast: false,
    });
    db.insert_event_with_thread_metadata(Scope::Channel(community, channel), &event, meta)
        .await
        .expect("insert event");
    event
}

async fn clear_attention_column(pool: &PgPool, community: CommunityId, event: &Event) {
    sqlx::query(
        "UPDATE thread_metadata SET attention_received_at = NULL \
         WHERE community_id = $1 AND event_id = $2",
    )
    .bind(community.as_uuid())
    .bind(event.id.as_bytes().as_slice())
    .execute(pool)
    .await
    .expect("simulate pre-migration NULL row");
}

async fn attention_state(
    pool: &PgPool,
    community: CommunityId,
    event: &Event,
) -> Option<DateTime<Utc>> {
    let row = sqlx::query(
        "SELECT attention_received_at FROM thread_metadata \
         WHERE community_id = $1 AND event_id = $2",
    )
    .bind(community.as_uuid())
    .bind(event.id.as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .expect("read attention_received_at");
    row.try_get("attention_received_at").expect("decode")
}

async fn is_neg_infinity(pool: &PgPool, community: CommunityId, event: &Event) -> bool {
    sqlx::query_scalar(
        "SELECT attention_received_at = '-infinity'::timestamptz FROM thread_metadata \
         WHERE community_id = $1 AND event_id = $2",
    )
    .bind(community.as_uuid())
    .bind(event.id.as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .expect("check -infinity")
}

async fn is_finite_attention(pool: &PgPool, community: CommunityId, event: &Event) -> bool {
    sqlx::query_scalar(
        "SELECT attention_received_at > '-infinity'::timestamptz FROM thread_metadata \
         WHERE community_id = $1 AND event_id = $2",
    )
    .bind(community.as_uuid())
    .bind(event.id.as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .expect("check finite")
}

/// Multi-batch classification with small batch limit, checkpoint resume across
/// a worker restart, upper bound enforcement (rows added past the bound stay
/// untouched), `thread_heads` invalidation, validation, and terminal completion.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn multi_batch_resume_bound_invalidation_and_completion() {
    let (pool, _scratch, db, store) = scratch("attn_bf_resume").await;
    let def =
        ThreadAttentionBackfill::with_batch_limit(NonZeroU32::new(2).unwrap()).expect("definition");
    assert_eq!(Backfill::id(&def).as_str(), THREAD_ATTENTION_BACKFILL_ID);

    let author = Keys::generate();
    let (c1, ch1) = create_community_and_channel(&db, &author).await;
    let base = Timestamp::now().as_secs() - 600;

    let root1 = insert_message(&db, c1, ch1, &author, "root1", base + 1, None, false).await;
    let earn1 = insert_message(
        &db,
        c1,
        ch1,
        &author,
        "earn1",
        base + 2,
        Some(&root1),
        false,
    )
    .await;
    let quiet1 = insert_message(
        &db,
        c1,
        ch1,
        &author,
        "quiet1",
        base + 3,
        Some(&root1),
        true,
    )
    .await;
    let root2 = insert_message(&db, c1, ch1, &author, "root2", base + 4, None, false).await;
    let earn2 = insert_message(
        &db,
        c1,
        ch1,
        &author,
        "earn2",
        base + 5,
        Some(&root2),
        false,
    )
    .await;

    // Simulate pre-migration NULL rows across both roots and replies.
    for ev in [&root1, &earn1, &quiet1, &root2, &earn2] {
        clear_attention_column(&pool, c1, ev).await;
    }

    // Seed two thread_heads: root1 has filtered_verified_id = '' (early-enable
    // poisoned stamp -> must be cleared AND bump updated_at); root2 has
    // filtered_verified_id = NULL (pre-enable rollout -> updated_at unchanged).
    let old_ts = DateTime::from_timestamp(1_700_000_000, 0).expect("old ts");
    sqlx::query(
        "INSERT INTO thread_heads (community_id, root_id, channel_id, filtered_verified_id, updated_at) \
         VALUES ($1, $2, $3, ''::bytea, $4), ($1, $5, $3, NULL, $4)",
    )
    .bind(c1.as_uuid())
    .bind(root1.id.as_bytes().as_slice())
    .bind(ch1)
    .bind(old_ts)
    .bind(root2.id.as_bytes().as_slice())
    .execute(&pool)
    .await
    .expect("seed thread_heads");

    // Start captures the upper bound before `past_bound` exists.
    let claim_a = start_and_claim(&store, &def).await;

    // Insert a row strictly past the captured bound (later created_at in same
    // community, and simulate a NULL row) to prove run_batch stops at the bound.
    let past_bound = insert_message(
        &db,
        c1,
        ch1,
        &author,
        "past bound",
        base + 200,
        Some(&root2),
        false,
    )
    .await;
    clear_attention_column(&pool, c1, &past_bound).await;

    // Run exactly one batch under worker-a, then release claim and resume from
    // the persisted checkpoint under worker-b (simulating worker restart).
    let first = store
        .run_batch(&def, &claim_a, &limits())
        .await
        .expect("first batch");
    assert!(
        matches!(first, BatchOutcome::Advanced { items: 2 }),
        "{first:?}"
    );
    let mid = record(&store, &def).await;
    assert_eq!(mid.batches, 1);
    assert_eq!(mid.items, 2);
    assert!(mid.checkpoint.is_some(), "checkpoint committed atomically");

    store.release(&claim_a).await.expect("release worker-a");
    let claim_b = claim(&store, &def, "worker-b").await;
    let rest = run_all_batches(&store, &def, &claim_b).await;
    assert!(
        matches!(rest.last(), Some(BatchOutcome::ReachedBound { .. })),
        "{rest:?}"
    );

    // Every row through the bound is classified accurately.
    assert!(is_neg_infinity(&pool, c1, &root1).await);
    assert!(is_finite_attention(&pool, c1, &earn1).await);
    assert!(is_neg_infinity(&pool, c1, &quiet1).await);
    assert!(is_neg_infinity(&pool, c1, &root2).await);
    assert!(is_finite_attention(&pool, c1, &earn2).await);
    // Row strictly past the upper bound was not touched.
    assert_eq!(attention_state(&pool, c1, &past_bound).await, None);

    // Check thread_heads invalidation semantics.
    let (fv1, upd1): (Option<Vec<u8>>, DateTime<Utc>) = sqlx::query_as(
        "SELECT filtered_verified_id, updated_at FROM thread_heads \
         WHERE community_id = $1 AND root_id = $2",
    )
    .bind(c1.as_uuid())
    .bind(root1.id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .expect("read root1 head");
    assert_eq!(fv1, None, "poisoned filtered_verified_id must be cleared");
    assert!(
        upd1 > old_ts,
        "clearing non-NULL stamp must bump updated_at"
    );

    let (fv2, upd2): (Option<Vec<u8>>, DateTime<Utc>) = sqlx::query_as(
        "SELECT filtered_verified_id, updated_at FROM thread_heads \
         WHERE community_id = $1 AND root_id = $2",
    )
    .bind(c1.as_uuid())
    .bind(root2.id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .expect("read root2 head");
    assert_eq!(fv2, None);
    assert_eq!(
        upd2, old_ts,
        "pre-enable NULL stamp must not bump updated_at"
    );

    // Validation checks through the bound and transitions to terminal Completed.
    assert_eq!(
        store
            .validate_and_complete(&def, &claim_b, &limits())
            .await
            .expect("validate"),
        ValidationOutcome::Completed
    );
    let done = record(&store, &def).await;
    assert_eq!(done.state, BackfillState::Completed);
    assert_eq!(done.items, 5);

    // Starting again is a no-op because completion is terminal.
    let again = fresh(store.start(&def, &limits(), &op()).await.expect("restart"));
    assert!(matches!(again, Control::Unchanged(_)), "{again:?}");
}

/// Validation fails if any row through the bound still has NULL
/// `attention_received_at` (for instance in a tombstoned community whose rows
/// were skipped by `admit_community`), and succeeds on `retry` once cleaned up.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn skips_gone_community_and_validation_fails_until_null_rows_are_gone() {
    let (pool, _scratch, db, store) = scratch("attn_bf_gone").await;
    let def = ThreadAttentionBackfill::new().expect("definition");
    let author = Keys::generate();
    let (active, active_ch) = create_community_and_channel(&db, &author).await;
    let (gone, gone_ch) = create_community_and_channel(&db, &author).await;
    let base = Timestamp::now().as_secs() - 600;

    let a_root = insert_message(&db, active, active_ch, &author, "ar", base + 1, None, false).await;
    let a_rep = insert_message(
        &db,
        active,
        active_ch,
        &author,
        "ap",
        base + 2,
        Some(&a_root),
        false,
    )
    .await;
    let g_root = insert_message(&db, gone, gone_ch, &author, "gr", base + 1, None, false).await;
    let g_rep = insert_message(
        &db,
        gone,
        gone_ch,
        &author,
        "gp",
        base + 2,
        Some(&g_root),
        false,
    )
    .await;
    for (c, ev) in [
        (active, &a_root),
        (active, &a_rep),
        (gone, &g_root),
        (gone, &g_rep),
    ] {
        clear_attention_column(&pool, c, ev).await;
    }
    sqlx::query("UPDATE communities SET deleted_at = now() WHERE id = $1")
        .bind(gone.as_uuid())
        .execute(&pool)
        .await
        .expect("tombstone community");

    let c = start_and_claim(&store, &def).await;
    let outcomes = run_all_batches(&store, &def, &c).await;
    assert!(
        matches!(outcomes.last(), Some(BatchOutcome::ReachedBound { .. })),
        "{outcomes:?}"
    );
    assert!(is_finite_attention(&pool, active, &a_rep).await);
    assert_eq!(attention_state(&pool, gone, &g_rep).await, None);

    assert_eq!(
        store
            .validate_and_complete(&def, &c, &limits())
            .await
            .expect("validate"),
        ValidationOutcome::Failed(Disposition::Failed)
    );
    let failed = record(&store, &def).await;
    assert_eq!(failed.state, BackfillState::Failed);
    assert!(
        failed
            .validation_detail
            .as_deref()
            .is_some_and(|d| d.starts_with("2 thread_metadata rows")),
        "{:?}",
        failed.validation_detail
    );

    // Operator removes residual tombstoned rows and retries validation.
    sqlx::query("DELETE FROM thread_metadata WHERE community_id = $1")
        .bind(gone.as_uuid())
        .execute(&pool)
        .await
        .expect("remove residual rows");
    let retried = fresh(store.retry(Backfill::id(&def), &op()).await.expect("retry"));
    assert!(
        matches!(&retried, Control::Applied(r) if r.state == BackfillState::Validating),
        "{retried:?}"
    );
    let c2 = claim(&store, &def, "worker-retry").await;
    assert_eq!(
        store
            .validate_and_complete(&def, &c2, &limits())
            .await
            .expect("validate retry"),
        ValidationOutcome::Completed
    );
}

/// A write-fenced deleting community defers the batch cleanly (no checkpoint
/// advance, zero attempts consumed); once deletion aborts, the backfill finishes.
/// A deleting community whose rows are already classified is not admitted and
/// does not block other communities.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn defers_deleting_community_with_null_rows_and_skips_already_classified() {
    let (pool, _scratch, db, store) = scratch("attn_bf_defer").await;
    let def = ThreadAttentionBackfill::new().expect("definition");
    let author = Keys::generate();
    let (active, active_ch) = create_community_and_channel(&db, &author).await;
    let (deleting, del_ch) = create_community_and_channel(&db, &author).await;
    let (clean_del, clean_ch) = create_community_and_channel(&db, &author).await;
    let base = Timestamp::now().as_secs() - 600;

    let a_root = insert_message(&db, active, active_ch, &author, "ar", base + 1, None, false).await;
    let a_rep = insert_message(
        &db,
        active,
        active_ch,
        &author,
        "ap",
        base + 2,
        Some(&a_root),
        false,
    )
    .await;
    let d_root = insert_message(&db, deleting, del_ch, &author, "dr", base + 1, None, false).await;
    let d_rep = insert_message(
        &db,
        deleting,
        del_ch,
        &author,
        "dp",
        base + 2,
        Some(&d_root),
        false,
    )
    .await;
    let c_root = insert_message(
        &db,
        clean_del,
        clean_ch,
        &author,
        "cr",
        base + 1,
        None,
        false,
    )
    .await;
    let _c_rep = insert_message(
        &db,
        clean_del,
        clean_ch,
        &author,
        "cp",
        base + 2,
        Some(&c_root),
        false,
    )
    .await;

    // Leave clean_del already classified; clear active + deleting to NULL.
    clear_attention_column(&pool, active, &a_rep).await;
    clear_attention_column(&pool, deleting, &d_rep).await;

    sqlx::query("UPDATE communities SET deletion_state = 'quiescing' WHERE id IN ($1, $2)")
        .bind(deleting.as_uuid())
        .bind(clean_del.as_uuid())
        .execute(&pool)
        .await
        .expect("fence deleting communities");

    let c = start_and_claim(&store, &def).await;
    assert_eq!(
        run_all_batches(&store, &def, &c).await,
        vec![BatchOutcome::Failed(Disposition::RetryScheduled)]
    );
    let waiting = record(&store, &def).await;
    assert_eq!(waiting.state, BackfillState::Running);
    assert_eq!(waiting.attempts, 0, "deferral burns no retry attempt");
    assert_eq!(waiting.checkpoint, None, "batch rolled back whole");

    // Abort deletion on `deleting` (leave `clean_del` still quiescing!).
    sqlx::query("UPDATE communities SET deletion_state = 'active' WHERE id = $1")
        .bind(deleting.as_uuid())
        .execute(&pool)
        .await
        .expect("abort deletion");
    let c2 = claim(&store, &def, "worker-after-abort").await;
    let outcomes = run_all_batches(&store, &def, &c2).await;
    assert!(
        matches!(outcomes.last(), Some(BatchOutcome::ReachedBound { .. })),
        "{outcomes:?}"
    );
    assert_eq!(
        store
            .validate_and_complete(&def, &c2, &limits())
            .await
            .expect("validate"),
        ValidationOutcome::Completed
    );
    assert!(is_finite_attention(&pool, active, &a_rep).await);
    assert!(is_finite_attention(&pool, deleting, &d_rep).await);
}

/// An empty `thread_metadata` table completes cleanly through validation.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn empty_table_completes() {
    let (_pool, _scratch, _db, store) = scratch("attn_bf_empty").await;
    let def = ThreadAttentionBackfill::new().expect("definition");
    let c = start_and_claim(&store, &def).await;
    assert_eq!(
        store
            .validate_and_complete(&def, &c, &limits())
            .await
            .expect("validate"),
        ValidationOutcome::Completed
    );
}

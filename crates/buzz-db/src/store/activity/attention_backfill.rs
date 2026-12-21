//! Backfill: classify pre-migration `thread_metadata.attention_received_at`
//! rows (`NULL` to relay arrival time or `'-infinity'`).
//!
//! Writers now populate `thread_metadata.attention_received_at` on every
//! ingest, import, soft delete, and user deletion. Pre-migration rows store
//! `NULL`, which is excluded from `idx_thread_metadata_attention_received`.
//!
//! This definition walks every row of `thread_metadata` in primary-key order
//! `(community_id, event_created_at, event_id)` through a captured upper bound.
//! Each batch reads one page of keys, admits only active communities that have
//! a `NULL` row on the page, updates those rows by joining `events` on the full
//! partition key `(community_id, created_at, id)`, and atomically invalidates
//! `thread_heads.filtered_verified_id` (in deterministic primary-key lock
//! order) for roots where an earning reply was newly indexed.
//!
//! Start this manual backfill only after every relay runs the write path that
//! populates `attention_received_at` and all older writers have exited: a writer
//! that still inserts `NULL` after the bound is captured leaves rows the
//! backfill never visits, and validation fails.

use std::num::NonZeroU32;

use buzz_core::CommunityId;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use uuid::Uuid;

use super::attention::earns_attention_sql;
use crate::store::backfill::{
    Backfill, BackfillId, BackfillTx, Batch, BatchProgress, BoxFuture, InvalidBackfillId,
    StepError, StepResult, Validation,
};
use crate::store::personal_read::ELIGIBLE_KINDS;

#[cfg(test)]
mod postgres_tests;

/// The stable ID. Changing the source set, ordering, mutation, or validation
/// requires a new ID.
pub const THREAD_ATTENTION_BACKFILL_ID: &str = "activity.thread_attention.v1";

/// Most `thread_metadata` rows one batch scans.
const BATCH_LIMIT: u32 = 1000;

/// Cap lock waits while holding page row locks on `thread_metadata` so
/// contention on `thread_heads` fails fast and retries instead of stalling
/// concurrent replies.
const UPDATE_LOCK_TIMEOUT_MS: i64 = 500;

/// A position in `thread_metadata`: its primary key `(community_id,
/// event_created_at, event_id)`. The derived order matches PostgreSQL's
/// primary-key order: `Uuid` and lowercase hex compare bytewise, like `uuid`
/// and `bytea`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ThreadAttentionPosition {
    /// The row's community.
    pub community_id: Uuid,
    /// The event's `created_at`.
    pub event_created_at: DateTime<Utc>,
    /// The event ID, as lowercase hex.
    pub event_id: String,
}

type Key = (Uuid, DateTime<Utc>, Vec<u8>);

impl ThreadAttentionPosition {
    fn from_row((community_id, event_created_at, event_id): Key) -> Self {
        Self {
            community_id,
            event_created_at,
            event_id: hex::encode(event_id),
        }
    }

    fn key(&self) -> StepResult<Key> {
        let event_id = hex::decode(&self.event_id)
            .map_err(|_| StepError::blocked("thread attention position event_id is not hex"))?;
        Ok((self.community_id, self.event_created_at, event_id))
    }
}

/// The durable backfill definition for `thread_metadata.attention_received_at`.
pub struct ThreadAttentionBackfill {
    id: BackfillId,
    limit: NonZeroU32,
}

impl ThreadAttentionBackfill {
    /// Construct the definition with its stable ID and default batch limit.
    pub fn new() -> Result<Self, InvalidBackfillId> {
        Ok(Self {
            id: BackfillId::new(THREAD_ATTENTION_BACKFILL_ID)?,
            limit: NonZeroU32::MIN.saturating_add(BATCH_LIMIT - 1),
        })
    }

    /// Construct with a smaller batch limit so tests exercise multi-batch
    /// checkpointing and resume.
    #[cfg(test)]
    pub(crate) fn with_batch_limit(limit: NonZeroU32) -> Result<Self, InvalidBackfillId> {
        Ok(Self {
            limit,
            ..Self::new()?
        })
    }
}

impl Backfill for ThreadAttentionBackfill {
    type Position = ThreadAttentionPosition;

    fn id(&self) -> &BackfillId {
        &self.id
    }

    fn description(&self) -> &str {
        "classify pre-migration thread_metadata.attention_received_at rows for agents-only thread filtering"
    }

    fn batch_limit(&self) -> NonZeroU32 {
        self.limit
    }

    fn capture_bound<'a>(
        &'a self,
        tx: &'a mut BackfillTx,
    ) -> BoxFuture<'a, StepResult<Option<ThreadAttentionPosition>>> {
        Box::pin(async move {
            // scope-lint: fleet: the bound covers every community's rows
            let row = sqlx::query_as::<_, Key>(
                "SELECT community_id, event_created_at, event_id \
                 FROM thread_metadata \
                 ORDER BY community_id DESC, event_created_at DESC, event_id DESC \
                 LIMIT 1",
            )
            .fetch_optional(tx.conn())
            .await?;
            Ok(row.map(ThreadAttentionPosition::from_row))
        })
    }

    fn run_batch<'a>(
        &'a self,
        tx: &'a mut BackfillTx,
        batch: Batch<'a, ThreadAttentionPosition>,
    ) -> BoxFuture<'a, StepResult<BatchProgress<ThreadAttentionPosition>>> {
        Box::pin(async move {
            let after = batch.after.map(ThreadAttentionPosition::key).transpose()?;
            let through = batch.through.key()?;
            let page = page_keys(
                tx.conn(),
                after.as_ref(),
                &through,
                i64::from(batch.limit.get()),
            )
            .await?;
            let Some(last_row) = page.last() else {
                return Ok(BatchProgress {
                    last: None,
                    items: 0,
                });
            };
            let last =
                ThreadAttentionPosition::from_row((last_row.0, last_row.1, last_row.2.clone()));
            let items = u32::try_from(page.len())
                .map_err(|_| StepError::blocked("batch read more rows than its limit"))?;

            // Admit only communities with unclassified rows on this page:
            // already-classified rows need no write, so a deleting community
            // with nothing left to classify must not hold up other communities.
            let mut communities = Vec::new();
            let mut created_ats = Vec::new();
            let mut event_ids = Vec::new();
            let mut admitted: Option<(Uuid, bool)> = None;
            for (community_id, event_created_at, event_id, needs_repair) in page {
                if !needs_repair {
                    continue;
                }
                let active = match admitted {
                    Some((current, active)) if current == community_id => active,
                    _ => {
                        let active = tx
                            .admit_community(CommunityId::from_uuid(community_id))
                            .await?;
                        admitted = Some((community_id, active));
                        active
                    }
                };
                if active {
                    communities.push(community_id);
                    created_ats.push(event_created_at);
                    event_ids.push(event_id);
                }
            }

            classify_rows(tx.conn(), &communities, &created_ats, &event_ids).await?;

            Ok(BatchProgress {
                last: Some(last),
                items,
            })
        })
    }

    fn validate<'a>(
        &'a self,
        tx: &'a mut BackfillTx,
        bound: Option<&'a ThreadAttentionPosition>,
    ) -> BoxFuture<'a, StepResult<Validation>> {
        Box::pin(async move {
            let Some(bound) = bound else {
                return Ok(Validation::Holds);
            };
            let (community_id, event_created_at, event_id) = bound.key()?;
            // scope-lint: fleet: validation covers every community's rows through the bound
            let remaining: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM thread_metadata \
                 WHERE attention_received_at IS NULL \
                   AND (community_id, event_created_at, event_id) <= ($1, $2, $3)",
            )
            .bind(community_id)
            .bind(event_created_at)
            .bind(event_id.as_slice())
            .fetch_one(tx.conn())
            .await?;
            Ok(if remaining == 0 {
                Validation::Holds
            } else {
                Validation::Violated(format!(
                    "{remaining} thread_metadata rows through the bound still have NULL attention_received_at"
                ))
            })
        })
    }
}

async fn page_keys(
    conn: &mut PgConnection,
    after: Option<&Key>,
    through: &Key,
    limit: i64,
) -> StepResult<Vec<(Uuid, DateTime<Utc>, Vec<u8>, bool)>> {
    // scope-lint: fleet: a batch pages across communities and admits each one it repairs
    let rows =
        match after {
            None => sqlx::query_as(
                "SELECT community_id, event_created_at, event_id, attention_received_at IS NULL \
                 FROM thread_metadata \
                 WHERE (community_id, event_created_at, event_id) <= ($1, $2, $3) \
                 ORDER BY community_id, event_created_at, event_id \
                 LIMIT $4",
            )
            .bind(through.0)
            .bind(through.1)
            .bind(through.2.as_slice())
            .bind(limit)
            .fetch_all(conn)
            .await?,
            Some((after_community, after_created, after_id)) => sqlx::query_as(
                "SELECT community_id, event_created_at, event_id, attention_received_at IS NULL \
                 FROM thread_metadata \
                 WHERE (community_id, event_created_at, event_id) > ($1, $2, $3) \
                   AND (community_id, event_created_at, event_id) <= ($4, $5, $6) \
                 ORDER BY community_id, event_created_at, event_id \
                 LIMIT $7",
            )
            .bind(*after_community)
            .bind(*after_created)
            .bind(after_id.as_slice())
            .bind(through.0)
            .bind(through.1)
            .bind(through.2.as_slice())
            .bind(limit)
            .fetch_all(conn)
            .await?,
        };
    Ok(rows)
}

async fn classify_rows(
    conn: &mut PgConnection,
    communities: &[Uuid],
    created_ats: &[DateTime<Utc>],
    event_ids: &[Vec<u8>],
) -> StepResult<()> {
    if event_ids.is_empty() {
        return Ok(());
    }
    let prev_lock_timeout: i64 =
        sqlx::query_scalar("SELECT setting::bigint FROM pg_settings WHERE name = 'lock_timeout'")
            .fetch_one(&mut *conn)
            .await?;
    let tightened = prev_lock_timeout == 0 || prev_lock_timeout > UPDATE_LOCK_TIMEOUT_MS;
    if tightened {
        sqlx::query("SELECT set_config('lock_timeout', $1, true)")
            .bind(UPDATE_LOCK_TIMEOUT_MS.to_string())
            .execute(&mut *conn)
            .await?;
    }

    let kinds: Vec<i32> = ELIGIBLE_KINDS.to_vec();
    let earns = earns_attention_sql("e.tags");
    // scope-lint: fleet: each row is matched by its own (community_id, event_created_at, event_id) key
    let sql = format!(
        "WITH targets(community_id, event_created_at, event_id) AS ( \
             SELECT * FROM unnest($1::uuid[], $2::timestamptz[], $3::bytea[]) \
         ), \
         updated AS ( \
             UPDATE thread_metadata tm \
             SET attention_received_at = CASE \
                 WHEN tm.depth >= 1 AND tm.root_event_id IS NOT NULL AND e.id IS NOT NULL \
                     AND e.deleted_at IS NULL AND e.kind = ANY($4) AND {earns} \
                 THEN e.received_at ELSE '-infinity'::timestamptz END \
             FROM targets t \
             LEFT JOIN events e ON e.community_id = t.community_id \
                 AND e.created_at = t.event_created_at AND e.id = t.event_id \
             WHERE tm.community_id = t.community_id \
                 AND tm.event_created_at = t.event_created_at \
                 AND tm.event_id = t.event_id \
                 AND tm.attention_received_at IS NULL \
             RETURNING tm.community_id, tm.root_event_id, \
                 (tm.attention_received_at > '-infinity'::timestamptz) AS earning \
         ), \
         locked_heads AS ( \
             SELECT h.community_id, h.root_id \
             FROM thread_heads h \
             JOIN (SELECT DISTINCT community_id, root_event_id FROM updated WHERE earning) i \
                 ON h.community_id = i.community_id AND h.root_id = i.root_event_id \
             ORDER BY h.community_id, h.root_id \
             FOR UPDATE OF h \
         ) \
         UPDATE thread_heads h \
         SET filtered_verified_id = NULL, \
             updated_at = CASE WHEN h.filtered_verified_id IS NOT NULL \
                 THEN clock_timestamp() ELSE h.updated_at END \
         FROM locked_heads l \
         WHERE h.community_id = l.community_id AND h.root_id = l.root_id"
    );
    // scope-lint: fleet: each row is matched by its own community_id key
    let result = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(communities)
        .bind(created_ats)
        .bind(event_ids)
        .bind(&kinds)
        .execute(&mut *conn)
        .await;

    if tightened && result.is_ok() {
        // Restore the engine's lock_timeout before returning so checkpoint
        // commit (`lock_row` on `backfills`) keeps its configured budget.
        sqlx::query("SELECT set_config('lock_timeout', $1, true)")
            .bind(prev_lock_timeout.to_string())
            .execute(&mut *conn)
            .await?;
    }
    result?;
    Ok(())
}

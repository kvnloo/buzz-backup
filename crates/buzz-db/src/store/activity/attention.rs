//! [`buzz_core::attention::earns_attention`] in SQL, for the stored-state
//! reads that decide unread and mentions in the database.

use buzz_core::attention::{AGENTS_AUDIENCE, AUDIENCE_TAG};

/// An SQL condition, true when the event whose `tags` column is the
/// expression `tags` earns a person's attention: the same answer as
/// [`buzz_core::attention::earns_attention`]. `tags` must be a trusted column
/// expression, never input.
pub(super) fn earns_attention_sql(tags: &str) -> String {
    format!(
        "NOT EXISTS (SELECT 1 FROM jsonb_array_elements(
            CASE WHEN jsonb_typeof({tags}) = 'array' THEN {tags} ELSE '[]'::jsonb END) AS tag
            WHERE tag->>0 = '{AUDIENCE_TAG}' AND tag->>1 = '{AGENTS_AUDIENCE}')"
    )
}

/// Arrival timestamp to index in `thread_metadata.attention_received_at`:
/// `Some(received_at)` for eligible attention-earning replies, or `None`
/// (stored as `'-infinity'`) for depth-0 stubs, ineligible kinds, and
/// agents-only replies.
pub(crate) fn thread_attention_received_at(
    event: &nostr::Event,
    depth: i32,
    has_root: bool,
    received_at: chrono::DateTime<chrono::Utc>,
) -> Option<chrono::DateTime<chrono::Utc>> {
    (depth >= 1
        && has_root
        && crate::store::personal_read::ELIGIBLE_KINDS
            .contains(&(u32::from(event.kind.as_u16()) as i32))
        && buzz_core::attention::earns_attention(event))
    .then_some(received_at)
}

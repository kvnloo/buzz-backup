-- Columns for skipping agents-only replies in GET /buzz/v1/me/activity thread
-- unread and previews when BUZZ_V1_SKIP_AGENTS_ONLY_THREADS_ENABLED is on.
-- Older relays ignore both nullable columns.
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '5s';

ALTER TABLE thread_heads
    ADD COLUMN IF NOT EXISTS filtered_verified_at TIMESTAMPTZ;

ALTER TABLE thread_metadata
    ADD COLUMN IF NOT EXISTS attention_received_at TIMESTAMPTZ;

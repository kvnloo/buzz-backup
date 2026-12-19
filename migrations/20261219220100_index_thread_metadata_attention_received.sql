-- Partial index of attention-earning thread replies by arrival for
-- GET /buzz/v1/me/activity when BUZZ_V1_SKIP_AGENTS_ONLY_THREADS_ENABLED is on.
-- Separate from 20261219220000 so a deployment applying migrations out of band
-- can prebuild it between the two (the new column is initially NULL on existing
-- rows, so the index starts empty):
--
--   CREATE INDEX CONCURRENTLY idx_thread_metadata_attention_received
--       ON public.thread_metadata (community_id, root_event_id, attention_received_at DESC, event_id ASC)
--       WHERE attention_received_at > '-infinity'::timestamptz;
--
-- A prebuilt index is skipped; otherwise it is built inline under the budgets
-- below. Either way it is then verified (docs/database.md Rule 6).
SET LOCAL lock_timeout = '1s';
SET LOCAL statement_timeout = '5s';

DO $$
BEGIN
    IF to_regclass('public.idx_thread_metadata_attention_received') IS NULL THEN
        CREATE INDEX idx_thread_metadata_attention_received
            ON public.thread_metadata (community_id, root_event_id, attention_received_at DESC, event_id ASC)
            WHERE attention_received_at > '-infinity'::timestamptz;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_index i
        JOIN pg_class c ON c.oid = i.indexrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relname = 'idx_thread_metadata_attention_received'
          AND i.indisvalid AND i.indisready AND i.indislive
          AND pg_get_indexdef(i.indexrelid) =
              'CREATE INDEX idx_thread_metadata_attention_received ON public.thread_metadata USING btree (community_id, root_event_id, attention_received_at DESC, event_id) WHERE (attention_received_at > ''-infinity''::timestamp with time zone)'
    ) THEN
        RAISE EXCEPTION 'idx_thread_metadata_attention_received invalid or wrong definition';
    END IF;
END $$;

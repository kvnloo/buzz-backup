-- Relay arrival of the newest live reply a fill scan verified for the thread,
-- so quiet agents-only tails do not re-check attention on every read when
-- BUZZ_V1_SKIP_AGENTS_ONLY_THREADS_ENABLED is on. Older relays ignore it.
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '5s';

ALTER TABLE thread_heads
    ADD COLUMN IF NOT EXISTS verified_received_at TIMESTAMPTZ;

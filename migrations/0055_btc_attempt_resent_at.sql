-- V16c: when the node last took an attempt sent again after it had forgotten every attempt of the owner (a restart with an empty mempool, an eviction).
-- last_sent_at (0014) cannot say it: it is also set by the first send and by a resend the node refused. Outcome reports the newest resent_at of the
-- owner, so the workflow gives the transaction the stuck time again from then, even when the wait that saw the resend failed and was retried.
ALTER TABLE btc_attempts ADD COLUMN resent_at timestamptz;
